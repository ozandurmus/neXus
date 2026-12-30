# Review brief: read-only API account for other systems

Status: `DO NOT FREEZE` (a review brief, no authority).

You review one contract before it is frozen and built. **Review it, do not redesign it.** The closing sentence of this prompt
may ask for a "design document"; for this consultation the reply is the review described here.

## Read

- `docs/design/READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md`: the contract under review, all of it.
- `docs/design/PO_DECISION_RECORD_2026_12_30_READ_ONLY_API_ACCOUNT.md`: what the Product Owner decided.
- `docs/design/UI2_0_C3_IDENTITY_SESSIONS_RBAC_CONTRACT.md`, sections 5 and 6: the frozen gate chain the contract amends.
- `AGENTS.md`: the rules of the repository.
- Code under `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/`: `security/RouteActionGate.java`,
  `security/GateChain.java`, `security/MachinePortConfiguration.java`, `security/NexusSecurityFilterChainConfiguration.java`,
  `security/AuditRequestContextFilter.java`, `security/routes/`, `privacy/PrivacyMaskingResponseBodyAdvice.java`,
  `policy/PolicyBulkhead.java`, `policy/PolicyController.java`, `policy/TopologyController.java`,
  `boot/DatabaseConfiguration.java`, and the controller of every route in the table of section 3.1.
- Deployment: `deploy/ui2/50-service-deployment.yaml`, `55-service-service.yaml`, `56-service-internal.yaml`, `60-ingress.yaml`,
  `deploy/hosta/traefik-config.yaml`, `deploy/ui2/openshift/`.

## Given, not up for review

A key without password; read only; allowed source addresses; a key valid 180 days at first; every request recorded in
detail; limits as settings per account that are not tight and never switch an account off; the entry point of the server may
be changed directly; the Product Owner names the addresses and chooses real or masked when the first account is opened; the
product switch is off until the three measurements of section 4 exist. Name a contradiction with one of these only if the
contract itself breaks it.

## Look for

1. **A way around the allow-list**: path normalisation, encoded or doubled slashes, path parameters (`;x=1`), a trailing
   slash, `HEAD`, prefix removal, the exact-then-one-wildcard lookup, forwards and error dispatches, static files, repeated
   or differently written query parameters, a parameter a controller reads that the table does not name.
2. **A way around the address check or the key handling**: forged headers, other ports, pods in the cluster, the machine port,
   timing, the uniform refusal, rotation, revocation, the place where the key could still be written down.
3. **A listed route that does work or leaks more than its class**: something started, written or computed at length; a
   field that holds more than the table says; a value that the masked view does not mask. Check each listed route in the code.
4. **A limit that harms people's screens**, or one that is so tight that a normal other system runs into it: threads,
   database connections, `PolicyBulkhead`, memory for the answer held before it is recorded, the usage insert.
5. **The records of section 7**: something that must not be stored but would be, a request that would leave no record, a
   table that can be flooded.
6. **What is missing before code can start**: an undefined term, a contradiction inside the contract, a lane that cannot ship
   alone, a test that would not prove what it claims.

## Answer

Numbered findings `F1`, `F2`, ... ordered by weight. Each one has: `BLOCKER`, `SHOULD` or `NOTE`; file and line; what goes wrong,
with a concrete request or state; the smallest change to the contract that settles it. `BLOCKER` means the contract must not
be frozen as written. Say "not verified" where you did not see it in a file. Do not list what is fine, except one line per
listed route of section 3.1 saying whether you read its controller and what you found. End with a verdict: `FREEZE`, `FREEZE
AFTER THE NAMED CHANGES` or `DO NOT FREEZE`. Use synthetic names and documentation addresses only.
