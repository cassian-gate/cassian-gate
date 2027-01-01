# Known problem in 2.1.0: some PASS verdicts can be wrong

*Applies to Cassian Gate 2.1.0. Published 26 December 2026. Rows 2 and 5 were completed later that day. Row 1 was extended and row 9 added on 27 December 2026. Rows 10 to 12 were added on 1 January 2027.*

Cassian Gate 2.1.0 can report PASS, with exit code 0, on a network that breaks one of your declared tests. We found this in our own testing.

**Who is affected.** Anyone who runs 2.1.0 with a test that matches a row in the table below. Most rows are about tests that check that something is *not* there: `expect: fail`, `route_absent` and `route_not_advertised_to`. Version 2.0.2 gives the same wrong PASS in most of these cases, so going back to it doesn't help.

**What to do.** Compare your topologies with the table and change the tests that match. If you relied on a PASS from one of those tests, run it again after the change.

| A PASS can be wrong when | What to do on 2.1.0 |
|---|---|
| **1. `--all-scenarios` runs several scenarios, and one of them injects a fault.** The fault stays in place when its scenario ends, so the later scenarios run on a network that is already broken. The same happens on a lab that you keep running: after a scenario with a fault, every later `cassian test <lab>` runs on the broken network. | Run each scenario by itself: `cassian test <topology.yaml> --scenario <id>`. Each run builds a new lab. On a lab that you keep, rebuild it after a scenario with a fault: `cassian up <topology.yaml> --reconfigure`. |
| **2. A route or BGP test gives a prefix without its mask.** `192.0.2.0` is read as `192.0.2.0/32`, so a route to `192.0.2.0/24` isn't found. Affects `route_present`, `route_absent`, `route_advertised_to`, `route_not_advertised_to`, `bgp_community`, `bgp_as_path` and `route_prefix`. | Always write the mask: `192.0.2.0/24`. |
| **3. A route or BGP test gives an IPv6 prefix.** `route_present`, `route_absent`, `route_advertised_to`, `route_not_advertised_to`, `bgp_community` and `bgp_as_path` look only at IPv4 routes, but `cassian validate` accepts an IPv6 prefix. | Don't use these tests for IPv6 prefixes. |
| **4. `evpn_bgp_session_up` has `expect: fail`.** The test can miss a session that is up. | Don't use this test with `expect: fail`. |
| **5. The router doesn't answer, or answers with nothing.** The test takes that as "not there". Affects the six tests in row 3, `route_prefix`, `ospf_neighbor_up`, `interface_state`, `evpn_mac_route_present`, `evpn_mac_route_absent` and `evpn_vni_route_present`, when they check that something is absent. An `exec` test with `expect: fail` is affected when its command fails. | Next to each one, add a test on the same node that makes the same check and has to find something: next to `route_not_advertised_to`, for example, `route_advertised_to` for a prefix that must be advertised. It fails when the router doesn't answer. |
| **6. `ping` has `expect: fail`, and the node has no `ping` command.** | Add a `ping` from the same node that has to succeed. |
| **7. `ping` or `tcp` has `expect: pass`, and the target answers only through the container management network.** The path you wanted to test can be down. | For `ping`, set `src_if` to the node's lab interface, for example `src_if: eth1`. A `tcp` test ignores `src_if` in 2.1.0, so don't take its PASS alone as proof of the path. |
| **8. `expect` is misspelled in a `ping`, `tcp`, `bgp_neighbor` or `exec` test.** `cassian validate` accepts it, and the test runs as `expect: pass`. | Write exactly `pass` or `fail`. |
| **9. `route_not_advertised_to`, or `route_advertised_to` with `expect: fail`, checks two routers that share more than one link, or whose BGP session runs between loopbacks.** The test looks at only one of the peer's link addresses. It misses a route that is advertised over another session, and it passes when there is no BGP session at that address at all. This can happen with the configuration that Cassian Gate generates. | On the peer, add `route_absent` for the same prefix. It fails when the route arrives by any path, also from another router. It doesn't see a route that the peer itself refuses. |
| **10. `ping` or `tcp` has `expect: fail`, and runs between two `host` nodes that one link joins directly.** Cassian Gate gives neither host its address, so nothing gets through and the test passes. | Put an `frr` node between the two hosts. |
| **11. `route_not_advertised_to`, or `route_advertised_to` with `expect: fail`, names a peer whose BGP session is configured under an interface name (BGP unnumbered, for example `neighbor eth1 interface remote-as external`).** `cassian up` removes the IPv6 link-local address that such a session needs, so the session usually stays down in the lab, and no route is advertised. When the session does come up, the test can miss a route that is advertised in it. | In the lab, configure the session with the peer's IPv4 address, for example `neighbor 192.0.2.1 remote-as 65002`. Next to the test, add `route_advertised_to` for a prefix that must be advertised. It fails when the session is down. |
| **12. One of the two tests in row 11 checks the default route `0.0.0.0/0`, and the router sends it with `default-originate`.** FRR doesn't list that route with the other advertised routes, so the test misses it. | On the peer, add an `exec` test with the command `vtysh -c "show ip bgp 0.0.0.0/0"` and the assertion `contains: "Network not in table"`. It fails when the peer has a default route from BGP, also from another router. Don't use `route_absent` for this: in a lab, the router already has a default route through the management network, so that test fails either way. |

Rows 2, 4, 5, 6, 7 and 9 to 12 also apply to `wait_for` steps in scenarios.

## One run doesn't cover both tests and scenarios

`cassian test <topology.yaml>` runs the declared tests and no scenarios. With `--scenario` or `--all-scenarios` it runs scenarios and skips the declared tests. The [CLI reference](cli-reference-v1.md) says that `--all-scenarios` runs after the steady-state tests; that is wrong. If your topology has both, run both.

## When it will be fixed

The fixes will be in the next release. It has no date yet, and there will be no 2.1.1: the fixes depend on changes made to the engine since 2.1.0. We will update this page when the release is out.

## How we know

We ran 2.1.0 against simulated router answers and checked its verdict in each case, next to similar cases where the verdict is right. For row 9 we also ran it against two real FRR routers, and for rows 10 to 12 in labs with real FRR routers and hosts. These are the cases we know of. There may be others.
