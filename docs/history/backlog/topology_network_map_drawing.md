# Network map drawn from the path topology (switches, load balancers, path exits)

status: planned · target: PO 2026-12-24

PO 2026-12-24 wants, later, a drawing of the topology the path engine builds: a network map with firewalls, switches, load balancers and networks, marking where a path leaves the known part. Read-only, masked like the device list. Depends on the switch routing nodes (PATH_ANALYSIS_DESIGN_AMENDMENT_2026_12_24_SWITCH_NODES.md) being accepted; load balancers are not in the topology yet.

2026-12-28: the map is live since 2026-12-26; switches, ACI, routers and load balancers are drawn. Measured 2026-12-28, read/drawn: switch 34/34, ACI 5/5, router 8/4 (NO_NETWORK_IN_MAP), load balancer 197/189 (AMBIGUOUS_NETWORK 4, DEFAULT_GATEWAY_NOT_READ 4); 19 gateway addresses have no holder. Not set to done: no Product Owner sign-off is recorded.
