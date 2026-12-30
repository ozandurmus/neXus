# Read-only API account, lane 3: port, gate, limits, usage record

## Status

Delivery note, 2026-12-30. Not an authority. It delivers lane 3 of section 10 of `READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md`
(`FROZEN`). **Nothing can be reached from outside**: the port is 0 (not opened) until lane 5 sets it, the product switch and
every account start off. Lane 4 is on main, so the three map routes marked (*) are on the list.

## What was built

| Part | Where (`ui2/service/.../service/`) |
|---|---|
| Own connector, own 16 threads; the order of checks; "no record, no answer" | `boot/ReadOnlyApiConfiguration`, `apiaccount/ReadOnlyApiFilter` |
| Closed list of 20 routes with their parameters, row lists and withheld fields | `security/ReadOnlyApiRoutes` |
| The second check in the gate, from the request attribute only | `security/RouteActionGate`, `GateChain`, `GateChainInterceptor` |
| Plain path, parameters, 5,000 row cut | `apiaccount/ReadOnlyApiTarget` |
| Address from the last `X-Forwarded-For` element, as the proxy sent it | `apiaccount/SentAddressValve`, `ClientAddress` |
| Limits of an account; "too many failures" of an address | `apiaccount/AccountLimits`, `FailedKeyAttempts` |
| The answer held in memory, withheld fields removed, rows and bytes counted | `apiaccount/ReadOnlyApiAnswer`, `ReadOnlyApiResponse` |
| One usage row for each request, one summary row for a flood of refusals | `apiaccount/ReadOnlyApiRecorder` |
| Notifications, daily removal of old usage | `notification/ReadOnlyApiAlerts` |
| Tables, grants, retention setting, removal function | migration `V504__read_only_api_usage_and_first_use.sql` |

- **Attribute.** The filter sets `ui2.gate.apiAccount` (`TopologyController.MACHINE_ACCOUNT_ATTRIBUTE`) on every API request, masked
  and real alike, so no map read of an API account asks for a rebuild. A client cannot set it. There is no second name.
- **Masking** is the existing one: a masked account is judged like aiview by the gate, and the one masker does the rest.
- **V504** replaces `ui2_apply_module_role_grants()` with the body of V502 plus the two tables. The next lane that replaces that
  function starts from V504.
- **Logs.** A malformed request line may hold a key, and Tomcat writes such a line at INFO; that logger is now at WARN. A request
  id that looks like a key is not taken over into the log.

## Found on the way: Tomcat rewrites the address header in the cluster

Section 4 says the service has no setting for forwarded headers and therefore sees the proxy's address. That is not so in
Kubernetes: Spring Boot finds the platform and switches on Tomcat's `RemoteIpValve` by itself. For a request from a private
address (the ingress proxy) it takes the last outside address out of `X-Forwarded-For` and leaves in the header what the caller
had put before it. A filter that reads the header there refuses every honest caller and judges a forged one by the forged address.

`SentAddressValve` therefore stands before every other valve and keeps the header lines of the API port as they were sent; the
filter reads nothing else, and without the valve every request is refused. Port 8080 is unchanged: the sign-in throttles use the
address found by `RemoteIpValve`. The contract text is not changed by this lane. The integration tests run with the setting of the
cluster (`server.forward-headers-strategy=native`).

## Two more withheld fields

Section 3.1 asks lane 3 to read every field once and to withhold further fields of an excluded subject. Two were found, both name
a person: `by` in the assigned values of an IPAM network (who set the value) and `last-modifier` in a Check Point rule (the
administrator who changed it last). They are removed on the API port only; people's screens keep them.

## The field contract of each route

`ui2/integration-tests/src/test/resources/read-only-api-fields.txt` holds every field of every listed route, by object; `any` marks
an object whose field names are data. When `ReadOnlyApiFieldPinTest` fails, the number in the failed test name is the line of that
object in the file (or of the route, when the object is not there). Read the new field first: if it belongs to a subject of
section 3.3, it goes to `ReadOnlyApiRoutes.WITHHELD_FIELDS`, else to the file.

## Names for the later lanes

**Configuration** (`ui2.read-api.*`, application.yml)

| Name | Environment variable | Start |
|---|---|---|
| `port` | `UI2_READ_API_PORT` | 0 = no port. **Lane 5 sets it.** |
| `threads` | `UI2_READ_API_THREADS` | 16 |
| `key-checks` | `UI2_READ_API_KEY_CHECKS` | 2 |
| `answers` | `UI2_READ_API_ANSWERS` | 8 |
| `policy-reads` | `UI2_READ_API_POLICY_READS` | 1 |
| `max-answer-bytes` | `UI2_READ_API_MAX_ANSWER_BYTES` | 33554432 (32 MB) |
| `proxy-networks` | `UI2_READ_API_PROXY_NETWORKS` | empty = the cluster's pod and service networks (`ReadOnlyApiSettings.CLUSTER_NETWORKS`); a value replaces them. **Lane 5 checks it for each platform** |

**Usage, for the screen**: `GET /api/v2/api-account-usage` (action `audit_log_read`, `security_admin` only, not aiview, not on the
API port). Parameters `account_id`, `before`, `before_id`; 200 rows a page, newest first; the next page takes `occurred_at` and
`usage_id` of the last row. Answer: `more` and `rows[]` with `usage_id`, `occurred_at`, `duration_ms`, `account_id`, `key_id`,
`client_address`, `method`, `route`, `route_ids`, `parameters`, `result`, `status`, `rows`, `bytes`, `requests`.

**Account page**: `GET /api/v2/api-accounts` also gives, in `access`, `usage_retention_days` and `usage_table_bytes`; for an account
and for each key when it was last used (`last_used_at`); for an account how often a limit refused it in the last day
(`limit_refusals_last_day`).
`PUT /api/v2/api-access` takes `usage_retention_days`, 30 to 730, else `400 USAGE_RETENTION_INVALID`; left out, it stays.

## What a caller gets

Base path `/read-api/v1`, header `Authorization: Bearer <key>`. A refusal is `{"error":"<code>"}` and nothing more.

| Status | Codes |
|---|---|
| 400 | `API_PARAMETER_NOT_ALLOWED` |
| 401 | `API_KEY_REFUSED`, the same for every reason |
| 403 | `API_ROUTE_NOT_ALLOWED` |
| 413 | `API_ANSWER_TOO_LARGE` |
| 429, with `Retry-After` | `API_LIMIT_REACHED` (limit of the account), `API_BUSY` (service-wide), `API_TOO_MANY_FAILURES` |
| 500 | `API_ANSWER_FAILED` |
| 503, with `Retry-After` | `API_ACCESS_UNREADABLE`, `API_NOT_RECORDED`, `DATABASE_BUSY`, `POLICY_BUSY` |

A refusal of the service itself (400, 403, 404, 409, 503) keeps its status and its closed code (`REQUEST_REFUSED` when it has
none), without its text. A cut table of a generic device says so with `limit_cut_to`.

**Result in the usage row**, the real reason:

- accepted: `OK`, `BUSY`, `UNAVAILABLE`, `NOT_FOUND`, `REQUEST_INVALID`, `REFUSED_BY_SERVICE`, `CONFLICT`, `ANSWER_TOO_LARGE`,
  `ANSWER_FAILED`;
- key and address: `ACCESS_OFF`, `SESSION_COOKIE`, `KEY_MISSING`, `KEY_UNKNOWN`, `KEY_WRONG`, `KEY_REVOKED`, `KEY_EXPIRED`,
  `ACCOUNT_OFF`, `ADDRESS_MISSING`, `ADDRESS_UNREADABLE`, `ADDRESS_OF_A_PROXY`, `ADDRESS_REFUSED`;
- limits: `RATE_LIMITED`, `DEVICE_LISTS_LIMITED`, `PARALLEL_LIMITED`, `KEY_CHECKS_BUSY`, `POLICY_READS_BUSY`, `ANSWERS_BUSY`;
- request: `METHOD_NOT_ALLOWED`, `PATH_NOT_PLAIN`, `ROUTE_NOT_ALLOWED`, `PARAMETER_NOT_ALLOWED`, `KEY_IN_REQUEST`;
- `ACCESS_UNREADABLE`, and `REFUSALS_SUMMED` for the summary row of a minute.

## Tests

| Named by the contract | Test |
|---|---|
| the list, every other route, method, path form and parameter | `ReadOnlyApiAllowListTest`, `ReadOnlyApiGateTest`, `ReadOnlyApiPortTest` (real server) |
| key, address, failures, every limit, no record no answer, no key in a log | `ReadOnlyApiFilterTest`, `ReadOnlyApiPortTest` |
| field names, withheld fields, size of the largest answers | `ReadOnlyApiFieldPinTest` |
| no job, no map rebuild, no row in another table | `ReadOnlyApiNoWorkTest` |
| usage rows, first use, retention, rights of the database roles | `ReadOnlyApiAccountStoreTest`, `AuditCoverageCompletenessTest`, `AuditRedactionPolicyTest`, `DatabaseRoleGrantMatrixIntegrationTest` |
| notifications | `ReadOnlyApiAlertsTest` |
| proxy networks when none are set | `ReadOnlyApiConfigurationTest` |

The numbers of the last run on the test server are in the report of the lane.

## Open points

1. **Times and sizes with real data are not measured.** A lane has no real data. With 1,000 firewalls, 300 switches and 20,000 routes
   of synthetic data each listed route is held below 8 MB and 5 seconds (times the test host's scale, `TestTimeouts`) by a test. The real numbers can be read from
   `api_account_usage` (`duration_ms`, `bytes`) once the first account is in use, before the limits are changed.
2. **Audit screen.** The rows of `api_account_key_address` are in the audit log. Showing their field values there needs an entry in
   `AuditPresentationAllowlist.java`, a guarded file this lane may not touch.
3. **Contract section 4** describes what `getRemoteAddr()` gives on port 8080 wrongly for Kubernetes (see above). The design of
   section 4 holds; the sentence should be corrected with the next amendment.
4. **Lane 5**: port number, NetworkPolicy, ingress rule, `UI2_READ_API_PORT`, the proxy networks, the three address measurements.
5. A request that Tomcat itself rejects as malformed (`400`) reaches no filter and leaves no usage row. It gets no data.
6. The summary row of the running minute is lost when the process is killed; a normal stop writes it.
7. Notifications go to syslog only, like the others of the product; while syslog is off, events are not kept for later. A revoked
   key or a refused address is not reported for a minute in which its refusals all went into the summary row.
8. When no key-check place and no answer place is free, the refusal cannot be recorded and is `503 API_NOT_RECORDED`, not `429`.
9. Rule names, comments and user criteria of a rule are rule content and may hold a person's name, as section 3.1 says.
10. **Interface names are not masked in the two inventory routes**, for aiview today and so for a masked account too: the masker
    knows `interface_name` and `zone`, but the inventory calls the field `name` and `interface`. An interface name that holds a
    real name would be seen. Changing it changes what aiview's screens show, so it is a decision and not part of this lane.
