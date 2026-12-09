# nexus-cli — every screen action from a shell

## Status

**FROZEN — 2026-09-22**, backlog `cli_parity_for_every_ui_action` (Product Owner
P1: "the product must not be UI-bound; every button needs a CLI counterpart").

## Principle

The CLI is the screen's HTTP calls, nothing more: the same routes, the same
session cookie, the same CSRF token, the same role gates. It has no side door
into the database or the artefact store (the older `bootstrap-*`,
`credential-*` and `backup-retrieve` commands are deployment-time tools and
stay as they are). Whatever the screen may do, `api <METHOD> <path> [json]` can
do; the named commands are the buttons spelled out.

## Where it runs

Inside the shipped image, as the `cli` launcher role:

```bash
kubectl -n ui2 exec -it deploy/ui2-service -- /app/nexus-cli login http://localhost:8080 <username>
```

The password is read from `NEXUS_CLI_PASSWORD` or the console prompt — never
from an argument. The session (cookie + CSRF token) is stored under
`$NEXUS_CLI_HOME/session.json` (default `~/.nexus-cli`, mode 0600; inside the
pod `HOME=/app/home`, an emptyDir that dies with the pod). `logout` ends the
server session and deletes the file.

## Commands

| command | the screen's equivalent |
|---|---|
| `devices` | Inventory list |
| `backups [deviceId]` | Backup fleet table / one device's History (with `baseline_artefact_id`) |
| `backup-run <deviceId> <reason> [backup\|snapshot]` | Backup Now / Snapshot Now |
| `backup-run-all <reason>` | Run Fleet Backup |
| `backup-download <artefactId> <reason> <dest>` | Download (audited before the first byte) |
| `backup-contents <artefactId>`, `backup-relist <artefactId>` | Contents, List now |
| `backup-compare <older> <newer>` | Compare |
| `backup-baseline <deviceId> <artefactId\|clear>` | Set / Clear baseline |
| `backup-target <deviceId> on\|off` | Backup targets switch |
| `policy`, `policy-set <on\|off> <cron> <days> <depth>` | Retention & Policies |
| `jobs [k=v …]`, `jobs-export <dest.csv> [k=v …]` | Jobs screen filters, pages, Export CSV |
| `jobs-stats`, `jobs-facets` | Jobs screen: header counts; state, type and device filter facets |
| `job-reconcile <jobId> <success\|failure\|still-unknown> <evidence> --yes` | Jobs > job detail > Reconcile (`job_reconcile_record`, security_admin): closes an OUTCOME_UNKNOWN job with the verified outcome and an evidence line; the evidence is required and sent as typed; without `--yes` it prints what it would send and sends nothing (exit 2) |
| `log-pipeline` | Log findings > Log detection pipeline panel (`system_log_read`; counts only) |
| `log-backtest [days=N] [budget_seconds=S]` | Administration > Log detection phases > Replay check card (`log_backtest_read`; operation_admin and security_admin; counts only; stores nothing) |
| `lifecycle-sources`, `lifecycle-advisory-sources` | Lifecycle sources panels: catalog sources (the `page_form` values an upload accepts, last uploads, entries needing review); advisory sources |
| `lifecycle-vendor-page <page_form> <file> --yes` | Lifecycle > Catalog sources > Upload vendor page (`lifecycle_catalog_write`; refused for aiview): UTF-8 file of 1 byte to 2 MiB, checked before any call; prints `upload_id`, `parsed`, `needs_review`, `skipped` or the server's `error` and `reason`; without `--yes` nothing is sent (exit 2) |
| `lifecycle-catalog` | Inventory > Lifecycle > Catalog: `GET /api/v2/lifecycle/catalog`, the operator catalog rows (`catalog_id`, vendor, kind, product, the three dates, source, note) and `can_manage` |
| `lifecycle-catalog-add vendor=<v> kind=HARDWARE\|SOFTWARE product=<p> [end_of_sale=YYYY-MM-DD\|none] [end_of_support=..] [end_of_engineering=..] [note=..]` | Catalog > Add row / Save (`POST /api/v2/lifecycle/catalog`; `lifecycle_catalog_write`, security_admin; audited): only the given keys are sent; an unknown or repeated key, `kind` outside the two words, a date that is not a real calendar date, a blank or over-200-character `product` and a note over 2000 characters are refused before any call; `none` sends null (UNKNOWN stays UNKNOWN); the vendor words are the server's and its refusal is printed |
| `lifecycle-catalog-set <catalogId> [same keys]` | Catalog > edit a row > Save changes (`PUT /api/v2/lifecycle/catalog/{id}`; `lifecycle_catalog_write`): reads the row first and keeps every key not given, so an edit never blanks a date by omission; an id not in the list is still put to the server when vendor, kind and product are given, and its answer is printed |
| `lifecycle-catalog-delete <catalogId> --yes` | Catalog > Delete (`POST /api/v2/lifecycle/catalog/{id}/delete`; `lifecycle_catalog_write`; audited); without `--yes` it reads the row, prints vendor, kind and product it would delete, and sends nothing (exit 2) |
| `lifecycle-catalog-import <file.csv> --yes` | Catalog > Import CSV (`POST /api/v2/lifecycle/catalog/import`; `lifecycle_catalog_write`): UTF-8 file of 1 to 1,000,000 bytes (the screen's limit) checked before any call; columns `vendor,kind,product,end_of_sale,end_of_support,end_of_engineering,note`; prints `imported` or the server's row errors; without `--yes` it prints the byte and line counts and sends nothing (exit 2) |
| `lifecycle-advisory <advisoryId>` | Lifecycle > Vulnerabilities > one advisory (`GET /api/v2/lifecycle/advisories/{id}`): devices and the fix rules with `state`, `decidable`, `line_sha256` and `can_decide_fix_rules` |
| `lifecycle-fix-rule <advisoryId> <product_key> <train> <take> <line_sha256> confirm\|reject --yes` | Lifecycle > Vulnerabilities > Confirm rule / Reject rule (`POST /api/v2/lifecycle/advisories/{id}/fix-rule-decision`; `advisory_fix_rule_decide`, security_admin; audited): `take` a whole number, `line_sha256` the 64 lowercase hex characters `lifecycle-advisory` printed (checked before any call); the server refuses a stale rule with `FIX_RULE_STALE` (printed, exit 1); without `--yes` it prints the rule and sends nothing (exit 2) |
| `inventory-collect <deviceId>`, `configuration-collect <deviceId>` | Collect now |
| `zone-matrix-versions`, `zone-matrix-version <versionId> [blocks]` | Zone matrix: published versions; one version (blocks needs `zone_matrix_zones_read`) |
| `zone-matrix-draft [blocks]`, `zone-matrix-template`, `zone-matrix-policies` | Zone matrix: draft with diff and publish check; template; policies |
| `zone-matrix-lookup <address> [versionId]` | Zone matrix: Lookup |
| `zone-matrix-zone-add <json\|@file>`, `zone-matrix-zone-update <zoneId> <json\|@file>`, `zone-matrix-zone-delete <zoneId> <revision>` | Zone matrix: add / edit / delete zone |
| `zone-matrix-cell-set <json\|@file>`, `zone-matrix-cell-clear <json\|@file>`, `zone-matrix-default-set <json\|@file>` | Zone matrix: set / clear cell, set default |
| `zone-matrix-service-set <json\|@file>`, `zone-matrix-service-set-delete <json\|@file>` | Zone matrix: save / delete service set |
| `zone-matrix-template-import <revision> [replace]`, `zone-matrix-discard <revision>` | Zone matrix: Import template, Discard draft |
| `zone-matrix-confirm-reference <json\|@file>`, `zone-matrix-publish <json\|@file>` | Zone matrix: Confirm reference, Publish (four-eyes) |
| `zone-matrix-evaluate [policyId\|-] [versionId\|-] [witnesses]`, `zone-matrix-summary [policyId\|-] [outcome\|-] [limit]` | Zone matrix: Evaluate; Violations and Coverage summary |
| `zone-matrix-run <policyId> [--version <versionId>]` | Zone matrix: start a stored (durable) run of one policy; prints `run_id`, `already_running`, `state` (no screen button) |
| `zone-matrix-finding-witness <findingId>` | Zone matrix: Violations > Show witness; the stored witness tuples of one finding (`finding_id` from the summary); needs `zone_matrix_zones_read`, audited (`WITNESS_VIEW`), refused for aiview |
| `report-catalogue`, `report-runs [limit]`, `report-run <runId>` | Reports: template catalogue and permissions; history; one run |
| `report-preview <json\|@file>`, `report-generate <json\|@file>` | Reports: Preview; Generate (the ZM-01 evidence report with `policy_id`, `outcome`, `include_blocks_appendix`; the server's refusals are the output) |
| `admin-accounts [--device <id>] [--csv]` | Stored administrator accounts (ADM-01): the fleet, or one device; `--csv` prints the server's CSV form; the AIView session sees `USR-` tokens |
| `report-download <runId> <dest>` | Reports: Download of a finished run |
| `policy-proposals <policyId>`, `policy-proposal-get <proposalId>` | Policy Insights / Saved proposals: the stored change proposals of a policy; one proposal with its items, state, `proposalDigest` and observation state (`policy_read`; masked for aiview). The reorder-only `policy-proposal` / `policy-proposal-preview` are unchanged |
| `policy-proposal-draft <policyId> <json\|@file> --yes`, `policy-proposal-update <proposalId> <json\|@file> --yes` | Save Draft: create a DRAFT, or replace a stored one (`policy_proposal_write`). The body is the screen's: `title` (1-120), `changeTicketRef`, `summaryNote`, `acrossSections`, `packageEquivalence`, `items[]` (`ruleId`, `findingQueue`, `insightType`, `evidenceGrade`, `evidenceCodes`, `optionKind`, `targetRuleId`, `differingCell`, `changeEffect`, `policyWarnings`, `decisionReason`, `expectedRuleHash`, `expectedObjectsHash`); read locally and sent as given, the server validates |
| `policy-proposal-submit <proposalId> --yes`, `policy-proposal-withdraw <proposalId> --yes`, `policy-proposal-clone <proposalId> --yes` | Submit; Withdraw; Clone to draft (`policy_proposal_write`; no body) |
| `policy-proposal-approve <proposalId> <digest> --yes`, `policy-proposal-reject <proposalId> <reason> --yes` | Approve (the 64 lowercase hex characters of `proposalDigest` the approver saw, shape checked locally; the server refuses a missing or stale one, a self-approval and a drifted rule set `409 RULE_CHANGED_WHILE_REVIEWING`; it records no approval note); Reject (reason 10 to 2000 characters) (`policy_proposal_approve`, security_admin) |
| `policy-proposal-propose-and-approve <policyId> <json\|@file> --yes` | One-click Propose & Approve (`policy_proposal_approve`, security_admin); same body as `policy-proposal-draft`. Every `policy-proposal-*` write is refused without `--yes`; the actor is the session, a refusal is printed as the server sent it with a non-zero exit code. The POL-01 report of a stored proposal: `report-generate '{"template_id":"POL-01","proposal_id":"<proposalId>","projection":"MASKED","format":"PDF"}'` (format PDF, CSV or XLSX) |
| `policy-offline-analyses <policyId> [page]`, `policy-offline-analysis <analysisId>`, `policy-offline-analysis-upload <policyId> <mappingJson\|@file> <file.csv\|file.csv.gz>`, `policy-offline-analysis-upload-by-rule <mappingJson\|@file> <file.csv\|file.csv.gz>` (no policy: the mapping names the `rule` column and each row goes to the stored policy that holds its rule), `policy-offline-upload-analyses <uploadId>`, `policy-offline-analysis-delete <analysisId>` | Policy / Rule usage: saved offline CSV analyses, one analysis, upload CSV with column mapping (a gzip-compressed `.csv.gz` is sent as it is; the 100 MB limit counts the decompressed bytes and a corrupt gzip is refused `CSV_GZIP_INVALID`), delete |
| `rou-ledger-readiness <policyId>` | Rule usage / Daily uploads: the "Evidence readiness" card; per policy, the rules with 90 or more covered days, under observation, with days but none counted (by the word of the latest day), with no log day yet and not tied to the ledger (counts, closed words and the newest ledger day; an `UNKNOWN` answer carries a reason and no count) |
| `rou-ledger-value-sets-delete <policyId>` | Rule usage / Daily uploads: "Delete observed value sets" (after its confirmation); deletes the observed value sets of one policy on demand (PO Q6; audited `policy_offline_write`; the manage role of the screen, refused for aiview). Daily usage counts, coverage, rule history and uploads stay; it cannot be undone. Prints `{deleted, valueSetsDeleted}`; `rou-ledger` carries `valueSetsHeld` (absent or null = UNKNOWN, never 0) |
| `path-query <json\|@file>`, `path-validate <json\|@file>`, `path-validation <validationId>` | Trace: path query, submit CLASS_0 hop validation, read hop validation outcomes |
| `topology`, `topology-overrides`, `topology-override-add <json\|@file>`, `topology-override-revoke <overrideId>`, `topology-rebuild` | Trace / Topology: held L3 topology, link overrides, create or revoke override, rebuild (`security_admin` for writes) |
| `policy-ha-pairs`, `policy-hygiene-summary` | Policy: HA pair policy comparison (SAME / HA_POLICY_DIVERGENT / UNKNOWN); cached fleet hygiene summary |
| `policy-local-gateway-coverage` | Policy: which enrolled ASA / FortiGate gateways are not in the policy counts and why (NO_STORED_CONFIGURATION / STORED_CONFIGURATION_NOT_READABLE); a vendor not read yet is NOT_READ_YET, never zero |
| `policy-hygiene <policyId> [page] [findingClass] [severity] [days]`, `policy-hygiene-csv <policyId> [findingClass] [severity] [days]` | Policy: hygiene findings of a policy; the same as CSV (printed as received) |
| `policy-rules-csv <policyId> [q] [hitFilter] [days] [sort] [order] [logState]` | Policy: the rules matching a query as CSV, every page, at most 20000 rows (printed as received; masked for aiview); `logState` (`SEEN`, `NOT_SEEN_IN_COVERED_PERIOD`, `NOT_EVALUABLE`, `NO_LEDGER_DAYS`, `UNKNOWN`) keeps the rules the uploaded logs show in that state |
| `policy-insights <policyId> [page] [type] [grade] [days]`, `policy-insight <policyId> <insightId> [days]`, `policy-rule <policyId> <ruleId> [days]` | Policy: insight list, one insight, one rule |
| `policy-tree [source] [container] [device]`, `policy-devices`, `policy-device <deviceId> [policy] [page] [q]` | Policy: tree; policies and devices; the policy of one device |
| `policy-show <policyId> [page] [q] [hitFilter] [days] [sort] [order] [logState]`, `policy-history <policyId> [rule] [page]`, `policy-object <objectId> [device] [policy]` | Policy: rules page (with `logState` the answer adds `logFilter {state, matched, evaluated, unreadable}`); change history; one object |
| `policy-domain-objects <domainId> <source> [page] [q] [type] [hygiene] [sort] [order] [scheduleState]` (`scheduleState`: `active`, `upcoming`, `expired`, `expiring` or `unknown`, as the Objects tab's time filter; e.g. `policy-domain-objects <domainId> <source> - - time - - - expired`), `policy-domain-object-usage <domainId> <source> <uid> [page] [sort] [order]`, `policy-domain-duplicates <domainId> <source> [page] [q]` | Policy domain: objects, object usage, duplicates |
| `policy-domain-installation <domainId> <source> [page] [q] [policy] [sort] [order]`, `policy-domain-unused\|-gateways\|-hits <domainId> <source> [page]` | Policy domain: installation, unused objects, gateways, rule hits |
| `policy-changes [from] [to] [policy] [device] [actor] [changeType] [field] [q] [cursor] [limit] [includeInitial]`, `policy-changes-csv` (same arguments), `policy-change-actors <revision>` | Policy: changes across the fleet; the same as CSV (printed as received); candidate administrators of an AMBIGUOUS actor (withheld from aiview) |
| `policy-sources`, `policy-collection <jobId>`, `policy-collect <sourceId> [CHANGED_ONLY\|FULL] [domainRef]` | Policy: collection sources; status of a collection job; the Collect button (`POST .../sources/{id}/collect`, same role gates) |
| `policy-lookup <policyId> <source> <destination> <service> [sourceZone] [destinationZone] [target] [context]` | Policy: lookup (read-only; `service` is `any`, `tcp/<port>` or `udp/<port>`; `-` leaves an optional field out) |
| `policy-install-status [vendor] [state] [q] [page]` | Operations: Policy installation, read-only monitoring |
| `notification-feed [--unread]` | Rail footer bell: the newest 50 notifications (`GET /notifications`, open to every signed-in role; masked for aiview); `--unread` keeps the rows whose `read_at` is null, filtered here, and says how many of the newest 50 |
| `notification-read <id>... --yes`, `notification-read --all --yes` | Rail footer bell: Mark read / Mark all read (`POST /notifications/read`, `notifications_mark_read`: operation_admin or security_admin, never aiview; the read state is one per installation, so it applies to everyone; without `--yes` it prints what it would do and sends nothing) |
| `notifications-routes` | Administration > Notifications and logging > Notifications, per-type rows: `GET /api/v2/config/notifications`, one line per notification type in the screen's order: enabled (yes/no), recipients (`default recipients` when blank), last sent (`never`) and last error (`none`); an answer whose route list cannot be read is printed and exits non-zero, never shown as no types |
| `notifications-route <type> [enabled=true\|false] [recipients=<address>[,<address>...]\|default]` | The same rows' enabled switch and recipients field: reads the saved settings, replaces only that type's `enabled` and/or `recipients` (`default` clears them so the default recipients apply) and `PUT`s the whole document back through the screen's own route (`security_admin`; the server checks the whole document and every address, the CLI checks only the type, the keys and `true`/`false`, and sends nothing when the type is not found exactly once in the saved settings) |
| `notifications-test mail [<type>]` | The "Send test" buttons: `POST /api/v2/config/notifications/test-mail` with `{"type":"<type>"}` (that type's recent events or a sample, to that type's effective recipients; the answer says `recent_events` or `sample`) or `{}` without a type (the default test mail); `notifications-test syslog` is unchanged |
| `log-fleet-findings [source=S] [limit=N]` | Administration > Notifications and logging > Fleet log findings: `GET /api/v2/log-templates/fleet-findings` (`system_log_read`, read-only; `source` an analysed source key, `limit` 1 to 200, default 50; the AIView session sees the server's masked answer) |
| `compliance`, `compliance-firewalls`, `compliance-controls` | Compliance: fleet overview, per-firewall results, control catalogue (`GET /compliance/overview`, `GET /api/v2/compliance/firewalls`, `GET /compliance/controls`; the server's body, printed unchanged) |
| `compliance-control <controlId>`, `compliance-device <deviceId>` | Compliance: one control (`GET /api/v2/compliance/controls/{controlId}`; a 404 is the server's answer), one device's result (`GET /devices/{deviceId}/compliance`) |
| `compliance-evaluate [deviceId]` | Compliance: Evaluate now (`POST /compliance/evaluate`, body `{}` or `{"device_id"}`); evaluates stored configuration and refreshes in the background, contacts no device, so no `--yes` |
| `cluster-member-diff <clusterMemberRef>` | Cluster member differences panel (`GET /clusters/{clusterMemberRef}/member-diff`); MEMBER_SPECIFIC differences are a review signal, not a fault: the server's answer is printed unchanged, with no verdict of the CLI's own |
| `management-tree <deviceId>` | Management server tree (`GET /devices/{deviceId}/management-tree`; a 404 `NOT_A_MANAGEMENT_SERVER` is printed as it comes) |
| `management-tree-ack <deviceId> <token> <yes\|no> <reason> --yes` | Management server tree: acknowledge (`yes`) or un-acknowledge (`no`) one item (`POST /devices/{deviceId}/management-tree/acknowledge`, body `token`, `acknowledge`, `reason`); the reason is required; without `--yes` it prints what it would send and sends nothing (exit 2) |
| `device-inventory <deviceId>` | Devices > device > Inventory (`GET /devices/{deviceId}/inventory`, action `device_read`: the inventory-reading roles; the server's answer, masked for an aiview session, printed unchanged; the id is percent-encoded) |
| `cluster-inventory <clusterMemberRef>` | The cluster view of the same tab (`GET /clusters/{clusterMemberRef}/inventory`, action `device_read`); printed unchanged |
| `device-configuration <deviceId>` | Devices > device > Configuration, the structured view (`GET /devices/{deviceId}/configuration`, action `device_read`); printed unchanged. The raw stored configuration text (`/configuration/text`, a separate action) is not a verb: it stays reachable only through `api` |
| `targets` | The narrow target list other screens use (`GET /api/v2/targets/summary`, action `target_summary_read`: every role but `policy_engineer`); printed unchanged |
| `project-plan` | Administration > Project plan (`GET /project-plan`, action `project_plan_read`: aiview, `replay_viewer`, only); printed unchanged |
| `job-window` | Job window (`GET /api/v2/job-window`); the server's body, the CLI never computes whether a window is open |
| `ssh-trust [deviceId]` | Administration > SSH trust: `GET /api/v2/ssh-trust[?device_id=]`, the mode and the host-key observations, printed as the server sends them |
| `ssh-trust-mode <warn\|strict> --yes` | SSH trust: set the mode (`PUT /api/v2/ssh-trust/mode`, `security_admin`; an unknown word is a usage error before any call) |
| `ssh-trust-accept <observationId> "ACCEPT NEW SSH KEY" --yes` | SSH trust: accept a new host key (`POST .../observations/{id}/accept`, `security_admin`); the operator types the exact phrase as an argument, as on the screen, and the CLI never supplies it; any other phrase is a usage error before any call |
| `ssh-trust-reject <observationId> --yes` | SSH trust: reject a new host key observation (`POST .../observations/{id}/reject`, `security_admin`) |
| `discovery-run <managementAddress> <vendor> <credentialReferenceId> --yes` | Add device > discovery: start a run (`POST /discovery/runs`, `onboarding_admin`, body `management_address`, `vendor`, `credential_reference_id`, nothing else); the run reads the device through the existing controlled job path, like the button; the vendor word is not checked in the CLI, the server's `reason_code` / `reason` on 422 / 409 is printed as it comes; the credential is a reference id, never a secret value |
| `discovery-run-read <runId>` | Add device > discovery: read a run (`GET /discovery/runs/{id}`); one header line (run, vendor, state, candidate count) and one line per candidate with the fields the server sends; a run still starting or running is shown as its state, not as 0 candidates; a replay viewer gets state and counts only and the CLI says the candidates are withheld for this role |
| `discovery-import <runId> <candidateId>[,<candidateId>...] [--credential <ref>] [--export-passphrase <ref>] --yes` | Add device > discovery: import the chosen candidates (`POST /discovery/runs/{id}/import`, `onboarding_admin`); one line per result (candidate, outcome, device, job, reason) and a count per outcome; exit 1 when any result is `refused` or `conflicting`; an empty candidate id in the list is a usage error before any call. Trust enrolment (`/discovery/ssh-trust/*`, `/discovery/pan-trust/*`) is not a named command: it carries fingerprints and an operator's claim, and stays with `api` |
| `job-cancel <jobId> --yes` | The Cancel button on a job: `POST /api/v2/jobs/{id}/cancel` (202 `cancelRequested`; 409 `JOB_NOT_CANCELLABLE` is printed with exit code 1) |
| `sessions` | Sessions panel: `GET /sessions` (`security_admin`); the first line states the session count and the idle timeout and absolute lifetime the server sent, then one line per session with its id, state, created, last seen, idle deadline, absolute expiry, `machine` yes/no and the identity label when the server has one; a non-2xx or unreadable answer is printed with exit code 1 and never as "0 sessions" |
| `session-revoke <sessionId> --yes` | Sessions panel, Revoke: `POST /sessions/revoke` body `sessionId` (`security_admin`); a missing id, a missing `--yes` or extra arguments is a usage error before any call; revoking the session the CLI itself uses is the server's call and its answer is printed |
| `device-delete <deviceId> [--backups keep\|remove] --yes` | Devices, Delete: `POST /devices/{id}/delete` (`onboarding_admin`); the body `backup_disposition` `KEEP` or `REMOVE` is sent only when `--backups` is given, the CLI never chooses for the operator, and any other word is a usage error before any call; deleting a registration removes database records only and sends nothing to the device; 409 `BACKUP_DISPOSITION_REQUIRED` is printed with "this device still has N backup artefacts: run again with --backups keep or --backups remove" and exit code 1; 404 `NOT_FOUND` is printed |
| `backup-orphan-delete <artefactId> --reason "<8 to 300 characters>" --yes` | Backups, Delete a backup of a deleted device: `POST /backups/{id}/delete` body `reason` (`backup_admin`); a reason outside 8 to 300 characters or a missing `--yes` is a usage error before any call; the server answers 202 `queued`, 409 `DEVICE_EXISTS` or 404 and it is printed |
| `credentials` | The stored credential references the device pickers offer: `GET /credentials` (`security_admin`); a first line says how many, then one line per entry with the reference id, display name and, when sent, kind and created; a secret is never in the answer; a non-2xx or unreadable answer is printed with exit code 1, never "0 credentials" |
| `device-credential-set <deviceId> <credentialReferenceId> --yes` | Device screen: Replace credential: `PUT /devices/{deviceId}/credential` body `{"credential_reference_id"}` (`onboarding_admin`, the route's `device_register` gate); prints "credential changed" or "already bound, nothing changed" from `changed`; 404 `NOT_FOUND` / 400 `CREDENTIAL_REFERENCE_NOT_FOUND` are printed with exit code 1; a draft device whose confirmation failed is confirmed again from the screen or `api POST /devices/{id}/confirm` (no confirm verb here); a missing id, a missing `--yes` or extra arguments is a usage error before any call |
| `device-secret-set <deviceId> <export_passphrase\|backup_receiver> <credentialReferenceId> --yes` | Device screen: second secret: `POST /devices/{deviceId}/secrets/{purpose}` body `{"credential_reference_id"}` (`onboarding_admin`); another purpose word is a usage error before any call, the server's 400 `UNKNOWN_PURPOSE` / `CREDENTIAL_REFERENCE_NOT_FOUND` and 404 `NOT_FOUND` are printed with exit code 1; the CLI only ever handles the reference, never a secret value |
| `overview` | Overview screen: `GET /api/v2/overview`, printed as received |
| `search <query> [limit] [group] [offset]` | Global search: `GET /api/v2/search?q=&limit=[&group=&offset=]` (`limit` default 20; `group` is `interfaces`, `routes` or `policy_objects`; the query is URL-encoded; an empty query is a usage error) |
| `security-scan-summary` | The latest daily security scan summary: `GET /api/v2/security/scan-summary/latest`, printed as received |
| `local-password-policy` | Administration > Access and identity > Password policy: the local-account password policy and its bounds (`security_admin`; off by default) |
| `local-password-policy-set key=value …` | Password policy: Save; keys `enabled`, `min_length`, `require_upper`, `require_lower`, `require_digit`, `require_symbol`, `history_count`, `max_age_days` (booleans `true\|false`, integers whole); only the named keys are sent, the server's refusal code, sentence and `problems` are printed |
| `api GET\|POST\|PUT <path> [json\|@file]` | anything else |

Exit codes: 0 success, 1 the service refused or failed, 2 usage / not logged
in, 3 the session is not allowed (401/403).
