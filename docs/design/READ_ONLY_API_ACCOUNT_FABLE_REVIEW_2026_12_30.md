<!-- Fable consultation 2026-12-30T11:38:49Z, model claude-fable-5-1; unaltered output -->

# Fable review: read-only API account contract (2026-12-30)

Reviewed: `docs/design/READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md` (whole), the decision record, C3 §5 and §6, AGENTS.md, the named security, privacy, policy, boot and deployment files, and the controller of every route in section 3.1. Where I did not open a file, the finding says "not verified".

## Findings

**F1. BLOCKER. The amendment to the frozen C3 contract is announced, not written.**
Contract §1 lines 24-27; `UI2_0_C3_IDENTITY_SESSIONS_RBAC_CONTRACT.md` §6.1 lines 689-694 ("one interceptor chain no route can bypass", test AG-J2 enumerates every route); `GateChain.java:137-246`.
What goes wrong: C3 is level-2 authority and says every request carries a session through E1 to E6. This contract creates a second entry to the same routes with no session. Freezing it as written leaves two FROZEN documents in contradiction, which AGENTS.md forbids reconciling silently. The contract also says "E2 and E3 stay" but E2, E3 run only inside `GateChain.evaluate`, after E1 has required a cookie (line 139); there is no way to run them for an API request today, and the contract does not say where they will run.
Smallest change: add a section "Amendment A-2026-12-30 to C3 §6.1" with the exact wording (API port only; E1' = key, account switch, address; E2 and E3 by the same `ActionRegistry` lookup through a new `GateChain` method that takes no session; E4' = the closed allow-list; E5, E6 unchanged; AG-J2 is extended to assert that every route reachable on the API port passes the API gate, never relaxed), and write that amendment into C3 in the same commit that freezes this contract.

**F2. BLOCKER. How `/read-api/v1` is removed is undefined, and one of the two ways bypasses the second barrier.**
Contract §3 items 1 and 5; `NexusSecurityFilterChainConfiguration.java:83-92`; `NexusRouteActionAuthorizationManager.java:85-109`; `RouteActionGate.java:64-66`; `SecurityWebMvcConfig.java:126-130`.
What goes wrong: if lane 3 removes the prefix with a servlet forward, the Spring Security chain does not run for the forwarded request (Boot's default dispatcher types are REQUEST, ERROR, ASYNC; `application.yml` sets none, not verified beyond that), so `RouteActionGate` never "checks the route again" and only the rollback interceptor would, which is registered only when the rollback switch is on. Separately, the gate decides on `getServletPath()` (decoded and normalised by Tomcat, path parameters removed) while Spring selects the handler from the raw request URI. A request such as `GET /read-api/v1/a/../devices` or `/read-api/v1//devices` must resolve to the same handler the gate judged, or to none.
Smallest change: state that the prefix is removed by a request wrapper that rewrites both the servlet path and the request URI, never by a forward; that the API gate decides on the same path form `RouteActionGate.decide` uses; and that `ReadOnlyApiAllowListTest` sends the `..`, `//`, `;x=1`, `%2F`, `%2e` and trailing-slash forms of every listed route and asserts that the handler Spring selects is the listed one or none.

**F3. SHOULD. The failure throttle blocks an address, which the contract says a limit never does, and it counts the wrong refusals.**
Contract §2 lines 47-48 versus §5 line 165; §3 line 53 order.
What goes wrong: an allowed server with a wrong path gets 403 ten times and is then answered 429 for 15 minutes for every request, including good ones. For a single-address account that is the account switched off.
Smallest change: the counter counts only key refusals (unknown, wrong, expired, revoked); 403 and 400 answers do not count; while an address is throttled, a request whose key is good is still served and only the would-be refusals get 429. Reword §5 accordingly.

**F4. SHOULD. The key format cannot be parsed as written, and "the same work done" is not specified for an unknown key id.**
Contract §2 lines 32-34 and 43-44.
What goes wrong: `owk_<key id>_<secret>` with a base64url secret, whose alphabet includes `_` and `-`, and a key id of unspecified alphabet: the split is ambiguous. For an unknown key id there is no stored digest to compare against, so the refusal is faster than for a wrong secret unless a dummy comparison is made.
Smallest change: fix the key id to a fixed length and an alphabet without `_` (for example 16 lowercase hex characters), the secret to 43 base64url characters, parse by position; on a missing row compare the presented digest against a constant digest with the same constant-time function (`GateChain.constantTimeEquals`, line 96).

**F5. SHOULD. "Column filters" of `/api/v2/ipam/networks` is undefined, so the query gate cannot enforce it.**
Contract §3.1 line 70; `IpamController.java:79-87` passes every remaining query key to `IpamNetworkService.filter` (`IpamNetworkService.java:403-425`).
Smallest change: list the names: `block`, `vlan`, `description`, `zone`, `role`, `environment`, `state`, `conflict`, `suggested`. The masked refusals of block, VLAN and description stay in the service as today.

**F6. SHOULD. `/devices` and `/devices/*` hold more than the table says.**
Contract §3.1 lines 73-74; `DeviceRegistrationController.java:374-394, 401-431, 483-493, 531-556`.
What goes wrong: beside name, model, version, role, addresses and state the bodies carry `backup_target`, `cluster_member_ref`, `ha_pair_claim`, `latest_job_*`, `enrollment_state`, `onboarding` (state, step, reason, source), `identity_check`, platform facts (`serial_number`, `hotfix_level`, `content_versions`, `uptime_text`, `platform_facts_source`), `peer_follow_reason`. The body of `identity_check` was not read (not verified); if it carries SSH host-key fingerprints it is "SSH trust", which §3.3 says is never on the list.
Smallest change: name the golden file of `ReadOnlyApiFieldPinTest` as the field contract per route, review it once before lane 3 ships, and either confirm `identity_check` holds no key material or withhold it on the API path.

**F7. SHOULD. The generic device list carries credential facts.**
Contract §3.1 line 77; `GenericDeviceController.java:164-178`.
What goes wrong: rows carry `login_account` (which units share one account, as an ordinal), `login_held`, `login_refused`, `last_login_at`. These describe the product's credentials, which §3.3 excludes.
Smallest change: either name these fields in the table as accepted, or withhold them on the API path and say so.

**F8. SHOULD. Unpaged routes outside the "whole lists" limit, and memory before the record.**
Contract §5 lines 146, 157, 198; `InventoryController.java:63-98, 179-208`; `GenericDeviceDetailController.java:103-135, 171-174`; `TopologyView.map`.
What goes wrong: `/devices/*/inventory` and `/clusters/*/inventory` return every interface and route of a device or cluster, unpaged. `/api/v2/generic-devices/*` reads every table of the device into memory and only then pages; the cut to 500 rows lowers neither the read nor the memory, and each call also builds the whole generic device list to find its row. "No record, no answer" means the whole body is buffered before the insert, with no size bound stated.
Smallest change: add the two inventory routes to the whole-lists limit; state that per-request memory for a generic device is the whole stored table set and that lane 3 measures the largest device; set one answer-size bound (for example 16 MB, answered 413 and recorded).

**F9. SHOULD. The policy bulkhead answers 503, the contract promises 429.**
Contract §5 line 156; `PolicyBulkhead.java:17-61`; `PolicyController.java:334, 488, 514, 544, 576, 684`.
What goes wrong: six listed routes run inside `heavy.run`, which answers `503 POLICY_BUSY` with `Retry-After: 5` after 1.5 seconds. The API's own one-permit wait does not stop that when people hold all four permits. A caller sees two different busy answers.
Smallest change: say that `503 POLICY_BUSY` can still come from the bulkhead, is recorded as `BUSY`, and that the API-side wait is in addition, not instead.

**F10. SHOULD. The usage table is CLASS 2 for every account, and the `ids` column is not always opaque.**
Contract §7 lines 192-193, 210; `InventoryQueryService.java:93-105`; `TopologyNamePseudonymizer.java:713-717`.
What goes wrong: `parameters` records `address` of the lookup, `q`, `filter`: addresses and search text typed by the other system, whether the account is masked or real. The `*` of `/clusters/*/inventory` is `cluster_member_ref`, an identity-bearing string (masked by `maskClusterName`); a masked account sends the pseudonym, which the service resolves (lines 96-105), a real account sends the real ref, and both land in `ids`.
Smallest change: declare the table CLASS 2 unconditionally (masked for aiview, no bundle, no Splunk) and say that `ids` and `parameters` hold what the caller sent.

**F11. SHOULD. Deployment facts lane 5 needs are not in the contract.**
`deploy/ui2/60-ingress.yaml:25-43` (every host, `/` prefix to port `http`); `56-service-internal.yaml:35-37` (8087 to 65535 open to every pod); `deploy/ui2/openshift/60-route.yaml` (no path, port `http` only); `deploy/hosta/traefik-config.yaml` (no `forwardedHeaders`, confirmed).
What goes wrong: the API port needs a more specific Ingress path rule to a new Service port, a NetworkPolicy rule admitting only the ingress pods (namespace `kube-system` on HOST-A; `openshift-ingress` on the platform, not verified), a second OpenShift Route with a path, and the 8087 range split around the API port. "OpenShift's router appends by default" is not verified by me.
Smallest change: list these four objects in lane 5 and mark the router behaviour `UNKNOWN until measured`, as §4 already does for Traefik.

**F12. NOTE. First-use row race.** Contract §7 lines 182-184. Two parallel first requests of one key from one address both insert `api_account_key_address`; the loser hits the unique constraint and, under "no record, no answer", gets 503. Say `on conflict do nothing`; the trigger fires once.

**F13. NOTE. Three undefined terms in the records and limits.** §2 line 48 "bounded table" (memory or database?); §7 line 198 whether a refused request whose usage insert fails is also answered 503; §5 line 154 what a key check that waited 2 seconds answers (429 or 503). Define each in one sentence.

**F14. NOTE. "Code that asks for a role gets denied" is only true for actions with a required role.** Contract §2 line 31; `RbacEvaluator.java:196-199` answers `NO_APPLICABLE_AUTHORITY`, which proceeds, for an action with no required token. All four listed actions have roles (`ActionRegistry.java:613, 649, 691, 875`), so the effect holds today; reword to "an action with a required role refuses". Each `may()` call in `IpamController.java:182-186` is two or three database reads (`RbacEvaluator.java:186-213`); count them in lane 3's cost model.

**F15. NOTE. Lane 4 needs a second request attribute.** `TopologyController.java:51, 59, 69` gate the refresh on `isReplayViewer`; a real-names API account is not a replay viewer. Name the attribute the API gate sets and the controller reads (for example `ui2.gate.apiAccount`).

**F16. NOTE. Wrong class name in §3.2.** The background count lives in `PolicySnapshotRepository.distinctRules()` (`ui2/persistence-policy/.../PolicySnapshotRepository.java:152-163`, `distinctRules.want(fingerprint)`), not in a class `PolicyDistinctRuleCache`. The exclusion itself is right.

**F17. NOTE. Query parameter rules.** §3 item 4 should say names are compared exactly after decoding, a repeated name is 400, and the Tomcat parameter count limit stands. `HEAD` rows record bytes 0 and empty rows.

## Section 3.1 routes, one line each

- `/api/v2/ipam/networks`: `IpamController.java:79-87` read. Stored list; one RBAC read for `label_write`; filter names unlisted (F5).
- `/api/v2/ipam/dc-networks`: `IpamController.java:125-130` read. Stored list, `page` and `size` only.
- `/api/v2/ipam/dc-networks/lookup`: `IpamController.java:132-137` read. The masked refusal is inside `lookupAnswer`, not read (not verified); policy names depend on a `policy_read` RBAC read.
- `/devices`: `DeviceRegistrationController.java:401-431` read. Six stored reads; `include` is refused by the gate; fields beyond the table (F6).
- `/devices/*`: `DeviceRegistrationController.java:374-394` read. Stored; `identity_check` and `onboarding` bodies (F6).
- `/devices/*/inventory`: `InventoryController.java:63-98` read. Stored run; unpaged (F8).
- `/clusters/*/inventory`: `InventoryController.java:179-208` read. Stored; pseudonym resolution of the ref (F10); unpaged.
- `/api/v2/generic-devices`: `GenericDeviceController.java:131-178` read. Connection state is a table read (`JooqGenericDeviceConnectionRepository.java:68-84`); login facts (F7).
- `/api/v2/generic-devices/*`: `GenericDeviceDetailController.java:94-137` read. Whole tables read, then paged; `filter` cut at 200 characters (F8).
- `/api/v2/topology`, `/map`, `/exits`: `TopologyController.java:49-73` read. The refresh check for a non-replay viewer is confirmed (`TopologyAutoRebuild.java:73-82`, debounced background change check); exclusion until lane 4 is right (F15).
- `/api/v2/topology/map/nodes/*/routes`: `TopologyController.java:76-83` read. Held graph in memory; no work.
- `/api/v2/policy/tree`: `PolicyController.java:464-469` read. Catalog and source hostnames from the database; not bulkheaded.
- `/api/v2/policy/policies/*`: `PolicyController.java:506-528` read. Bulkhead; snapshot cache with single flight (`PolicyQueryService.java:1080-1100`); the unlisted parameters are refused by the gate.
- `/api/v2/policy/policies/*/rules`: `PolicyController.java:330-336` read. Bulkhead; `days` unlisted, default applies.
- `/api/v2/policy/devices/*`: `PolicyController.java:481-495` read. Catalog read twice; bulkhead page.
- `/api/v2/policy/domains/*/objects`: `PolicyController.java:567-600` read. Bulkhead; `source` required; `labels`, `hygiene`, sort fields unlisted.
- `/api/v2/policy/domains/*/gateways`: `PolicyController.java:672-686` read. Bulkhead; cost of `inventoryChunks` (`PolicyQueryService.java:282`) not verified.
- `/api/v2/policy/objects/*`: `PolicyController.java:537-551` read. Bulkhead; with `device` only it loads every policy of that device until the object is found; expansion capped at 500.

## Verdict

**FREEZE AFTER THE NAMED CHANGES.** F1 and F2 must be settled in the text before freezing; F3 to F11 should be settled with it, since each changes what lane 3 or lane 5 builds; F12 to F17 can be one-line edits at the same time. None of the findings contradicts a Product Owner decision of section 11.
