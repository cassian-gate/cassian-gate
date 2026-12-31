# Invariant Packs

This directory contains supporting adoption content.

Packs are secondary surfaces.
They are not the official first-run proof.
They do not replace failure-demonstrating examples or scenario content.

## Current supporting packs

- `datacenter-bgp-safety.yaml`
- `sonic-bgp-base`, built in (below); this directory holds no copy of it

## Where packs come from

A topology's `packs:` entry expands only from the product's built-in pack table (`builtin_invariant_packs` in `src/cassian_model.py`). A file in this directory is never expanded. An unknown pack name fails with exit code `2`.

## sonic-bgp-base

The SONiC base pack. It is built in. It expands to two invariants on the nodes of `contrib/topologies/sonic-proof/`, the `sonic-vm` node `s1` and its FRR peer `r1`:

- `s1_advertises_loopback_to_r1`: `route_advertised_to`, `s1` advertises `192.0.2.95/32` to `r1`.
- `s1_not_advertising_unused`: `route_not_advertised_to`, `s1` does not advertise `203.0.113.95/32` to `r1`, a prefix no node of the pair advertises.

## Purpose

Each pack groups only already-supported invariant semantics.
`datacenter-bgp-safety` is a bounded reusable artifact for current EVPN/BGP session safety checks.

## Authority boundary

Packs are declarative shortcuts only.

They do not:

- determine verdicts by themselves
- change lifecycle behavior
- change authority boundaries
- act as authoritative artifacts

Truth still comes from the resulting invariant verdicts in normal gate execution.
