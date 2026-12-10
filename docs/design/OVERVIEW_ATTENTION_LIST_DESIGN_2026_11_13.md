# Overview attention list — design note

**Status:** DRAFT — for Product Owner approval. Not implementation authority for anything beyond the PO direction of
2026-11-13 it answers. When approved, it becomes amendment C of `OVERVIEW_EXCEPTION_SCREEN_CONTRACT.md` (FROZEN
2026-09-23; amendments A and B), whose posture tiles, headline and pillars it replaces on the default (non-wall) view.

**PO approved 2026-11-13 (relayed by the PO session after review of the mockup), these three points only:** one row
per finding (§2), an expired license / subscription / support contract is Review (§3, `license-expired`), and the
stale-backup threshold is 7 days (§3, `backup-stale`). Everything else in this note stays DRAFT.

**PO direction 2026-11-13:** the Overview answers "what should I look at today", like the landing pages of Tufin
SecureTrack, AlgoSec Firewall Analyzer and FireMon Security Manager (`EXEC_OVERVIEW_DESIGN_2026_09_25_ASTRA.md` §A),
not with counters.

**Mockup:** `~/Codo/ops-scripts/overview-attention-mockup-1113.html` (synthetic, masked names only).

## 1. The screen, top to bottom

1. **Header** — title, "as of", the existing freshness chip (unchanged).
2. **Attention list** — one row per finding, most severe first (§3). The first thing on the page.
3. **Fleet summary** — one compact card of four facts, each a link to its list: enrolled devices, clusters ready for
   failover, backup targets with a stored backup, devices read in 24 h. No bars, no deltas.
4. **Compliance by framework** — kept (it is the one view of where failures concentrate; each bar opens Compliance).

Removed from the default view: verdict word card, four pillars, change pulse, estate map, "most widespread critical
failures" (now the detail line of the compliance row), "software in service" line, the "estate details" disclosure
(still on Devices › Fleet summary). Wall mode (`?wall=1`) is unchanged in this release.

## 2. One row

```
[severity word]  what (count + noun)                         since (age, exact on hover)   Open →
                 where: up to three masked names, "and N more"
                 detail: one line of context (optional)
```

- **What**: the finding in plain words, with the count of affected objects.
- **Where**: masked names as the app shows them (`hostname` / `cluster_member_ref`, masked by the server for the
  aiview role). At most three, then "and N more". Names are text; the row has one link.
- **Since**: the age of the evidence behind the row (§3 names which time per rule). UNKNOWN when there is none.
- **Link**: one link to the screen and filter that resolves it.
- A finding is one row however many devices it touches; a device with three findings appears in three rows.
  (Alternative for the PO: one row per device. Rejected for now: 19 devices without a backup would be 19 rows.)
- The list shows the first 8 rows and a "Show all N" toggle; UNKNOWN rows are always shown.

## 3. Rules (the one place in code: `ui2/frontend/src/screens/overview/attentionRules.ts`)

Severity words: **Act now** (critical), **Review** (serious), **Watch** (warning). A source that could not be read is
an **UNKNOWN** row (grey), never a silent zero. Ordering: severity (Act now, Review, UNKNOWN, Watch), then the fixed source rank below, then affected
count (descending), then newest evidence first.

| Rank | Rule key | Source (existing read) | Condition | Severity | Since | Link (target screen) |
|---|---|---|---|---|---|---|
| 1 | `ha-not-ready` | failover summary + device list | cluster readiness `NOT_READY` | Act now | newest readiness evaluation | Operations › HA, `readiness=NOT_READY` |
| 2 | `backup-missing` | overview `estate.devices` | backup target with no stored backup | Act now | — (never) | Backups, without archive |
| 3 | `advisory-exploited` | lifecycle `vulnerabilities` | device AFFECTED by an advisory whose CVE is in CISA KEV | Act now | advisory feed loaded | Lifecycle and security |
| 4 | `compliance-critical` | overview `estate.devices.critical_fail` | firewall fails at least one critical check | Act now | compliance evidence time | Compliance, critical + fail |
| 5 | `advisory-critical-high` | lifecycle `vulnerabilities` | device AFFECTED by a critical/high advisory (not exploited) | Review | advisory feed loaded | Lifecycle and security |
| 6 | `backup-stale` | overview `estate.devices.last_backup_at` (new field, §5) | newest stored backup older than 7 days | Review | newest backup | Backups |
| 7 | `failed-jobs` | overview `exceptions.failed_jobs` | at least one job failed in 24 h | Review | latest failure | Operations › Jobs, FAILED, 24 h |
| 8 | `not-read` | overview `estate.devices.last_read_at` | enrolled device never read, or last read over 72 h | Review | last read | Devices, `inventory_age=stale` |
| 9 | `license-expired` | lifecycle `licenses` | license / subscription / support contract expired | Review | expiry date | Lifecycle and security |
| 10 | `license-30` | lifecycle `licenses` | expires within 30 days | Review | expiry date | Lifecycle and security |
| 11 | `license-60` | lifecycle `licenses` | expires in 31–60 days | Watch | expiry date | Lifecycle and security |
| 12 | `read-ageing` | overview `estate.devices.last_read_at` | last read 24–72 h ago | Watch | last read | Devices, `inventory_age=stale` |
| 13 | `live-patch-missing` | lifecycle `live_patch.missing` | Check Point device reports no Live Patch package | Watch | Live Patch read | Lifecycle and security |
| 14 | `ha-unknown` | failover summary | cluster readiness `UNKNOWN` | Watch | newest evaluation | Operations › HA, `readiness=UNKNOWN` |
| 15 | `change-unknown-actor` | change feed (user changes, 7 days) | change with no known actor | Watch | newest such change | Changes › Timeline |
| 16 | `zone-matrix-violations` | stored zone matrix summary, `GET /api/v2/zone-matrix/summary` (plane Policy; skipped without it) | one row, never split: the server's headline sentence ("N rules violate the zone matrix (vK) ..." or "at least N"), the outside-the-headline split, NOT_EVALUABLE / UNKNOWN / STALE / INCOMPLETE / not-evaluated / older-version counts and findings resolved by a version change in the last 7 days; no active version: no row; no row when everything is evaluated, current, complete and clean | Act now (a critical rule violates); Review (rules violate, or a version change resolved findings); UNKNOWN (nothing proven, something undecided); never Watch, never "OK" | oldest policy snapshot | Zone matrix |
| 17 | `failover-incident-open` | open failover incidents, `GET /api/v2/cp-failover/incidents` (Operations module; any reader; every vendor's runs; skipped without the module) | at least one listed incident: "N failover incidents open", plus "M block every failover in the estate" when some listed incident has `blocksEstate` (an unresolved send); names are the masked unit names the server sent (up to 3, then "and N more"), never an id; none listed: no row | Act now (some incident blocks every failover in the estate); Review (otherwise) | oldest `openedAt` | Operations › HA and failover (the incidents panel) |
| 18 | `policy-schedule-ended` | stored fleet hygiene summary, `GET /api/v2/policy/hygiene-summary` (`expiredDetailTotals.ended`; no device contact; Policy module; skipped without it) | "N rules have a schedule that has ended (as of <asOf>)", counting rules whose stored schedule was evaluated; the row says that Cisco ASA and FortiGate rules whose schedule is not evaluated are not in the count; `ended = 0`: no row | Review | `asOf` (the oldest analysis instant behind the count) | Policy › Hygiene |
| 19 | `policy-gateway-coverage` | the same stored fleet hygiene summary, `GET /api/v2/policy/hygiene-summary` (`localGateways`, the integers `enrolled`, `listed`, `noStoredConfiguration`, `notReadable` per vendor `cisco_asa` / `fortinet`; no device contact; Policy module; skipped without it) | one row, never split by vendor, both vendors named: "N enrolled Cisco ASA / FortiGate gateways are not in the policy counts: X have no stored configuration yet, Y have a stored configuration that could not be read. Their policy is UNKNOWN, not 'no findings'." N = X + Y over both vendors (the one arithmetic of the Hygiene screen, `modules/policy/gatewayCoverage.ts`); counts only, no names, so the row is the same for a masked session; none missing: no row | Watch | none (the answer carries no stamp for the coverage; the row prints "—", not the summary's time) | Policy › Hygiene |
| 20 | `log-findings-open` | the per-device log chips, `GET /api/v2/log-findings/chips` (the read the Devices list already makes; Operations and Inventory modules, skipped without either; no device contact) | one row, counting devices (not findings, not clusters) whose chip is `FINDINGS` with severity `CRITICAL`, and those with `ATTENTION`: "N devices have an open CRITICAL log finding, M an open ATTENTION finding (last W days)", W from the answer's `window_days` (no window words when the answer does not say one); "at least N" when the answer is `truncated`; names are the masked hostnames of the overview's device list joined on the chip's `device_id` (up to 3, CRITICAL devices first, then "and N more"), never an id; shown only when `enabled` is true and `shadow` is false (the Devices list's own gate); shadow, off or nothing open: no row | Act now (some device has an open CRITICAL finding); Review (only ATTENTION) | none (the answer carries no evidence time; the row prints "—") | Devices, filtered `log=critical` (or `log=attention` when no CRITICAL) |
| 21 | `log-pipeline-blind` | the log detection indexer state, `GET /api/v2/log-findings/pipeline` (`SYSTEM_LOG_READ`, Operations module; counts and closed words only, no device contact; read for a session entitled to Operations and able to follow the link, below) | one row when `chunks.statuses` holds chunks in `MASKING_UNAVAILABLE`, `UNREADABLE`, `STORE_UNAVAILABLE`, `LINE_TOO_LONG` or `LINE_COUNT_MISMATCH` ("N log chunks could not be read, so their device-days are not evaluated (statuses: LINE_TOO_LONG 2, ...)"), and/or when the indexer looks stuck: `pending` > 0 and `newest_indexed_age_minutes` greater than 12 times the `pass_minutes` the server sent ("The log detection indexer looks stuck: N chunks are waiting and the newest indexed chunk was indexed about H hours ago"); both in one row; counts say "chunks", never devices; `UNSUPPORTED`, `PRUNED` and `NOT_APPLICABLE` are named in the detail, never counted as faults; while in shadow the row still shows and says "(log detection is in shadow)"; off, `NO_CHUNKS` or nothing wrong: no row | Review | the newest indexed chunk's time, for the stuck case only; "—" otherwise | Administration › Notifications and logging › Log detection pipeline for a session that can read Administration, else the Devices list |
| 22 | `script-runs` | the script list, `GET /api/v2/scripts` (`script_read`, Operations module; the read the Operations › Automation › Script execution screen already makes; no device contact; skipped without the Operations module) | up to two rows, same rank, the runner row first: "The script runner is not available; N enabled scheduled scripts will not run" (the top-level `runner_available` is false and at least one enabled script has a schedule; none scheduled: no row), and "N enabled scripts failed their latest run" for enabled scripts whose latest FINISHED run (`last_run_outcome`) is `FAILURE` or `TIMED_OUT`, naming up to 3 (newest first) as "NAME (FAILURE)" / "NAME (TIMED_OUT)" and "+N more"; disabled scripts and scripts with no finished run are never counted; no failure and a runner that is there (or nothing scheduled): no row | Review | the oldest failed run's finish time for the failure row ("oldest failed run finished"); "—" for the runner row (the answer carries no time) | Operations › Automation › Script execution |
| 23 | `event-feed-dead` | the event trigger status, `GET /api/v2/event-trigger/status` (system log read action, Operations module; the read the Operations › Event trigger screen already makes; no device contact; skipped without the Operations module) | one row, never split by vendor: "Event feed: the receiver is not listening (PROBLEM); N of M enrolled event sources not delivering (disconnected, stale or degraded). Policy collection continues on its schedule (6-hourly policy, daily configuration)". The receiver clause needs a receiver with a configured transport and port that is not listening, or the problem word `BIND_FAILED` / `DEDUPE_KEY_MISSING`; the sources clause counts enrolled sources whose `livenessState` is `DISCONNECTED`, `HEARTBEAT_STALE` or `DEGRADED`; "at least N of at least M" while the status lists only part of the sources (`sourcesMore` above 0); nothing configured and nothing enrolled, or a listening receiver with every enrolled source `CONNECTED`, `HEARTBEAT_OK` or `PASSIVE_NO_HEARTBEAT`: no row | Review | the status answer's `generatedAt` ("status read") | Operations › Event trigger |

Rule 19 (added 2026-12-09, backlog `overview_attention__policy_gateway_coverage_row`; PO priority 4, is the policy pull really covering the estate): **its severity and rank are an engineering default awaiting the Product Owner's word, not a Product Owner decision.** It reads the body rule 18 already fetches, so it adds no request. A summary without `localGateways` means the service has not read the coverage: UNKNOWN, never zero, so there is no row and the source status line says "the gateway coverage is not available, so gateways missing from the policy counts are not counted". A malformed block (wrong type, negative or fractional count, a vendor without all four integers) is treated the same way: a status note, never a count. A vendor the block does not carry makes no claim; a gateway whose policy was never read has UNKNOWN policy, not "no findings" (AGENTS.md fail-closed law). A failed summary read keeps rule 18's single UNKNOWN row (source rank 26); no second row is added. The row opens Policy › Hygiene, where the Hygiene screen prints the same sentence.

Rule 20 (added 2026-12-09, backlog `overview_attention__log_findings_row`; PO priority 2, log anomaly detection, `LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md` sections 7.1, 7.4 and 9): **its severity and rank are an engineering default awaiting the Product Owner's word, not a Product Owner decision.** It adds the one read the Devices list already makes and no other request; the route is `SYSTEM_LOG_READ`, owned by the Operations module, and the row opens the Devices list, so a session that lacks Operations or Inventory (or, without module entitlements, the Devices and PacketAnalysis planes the Devices list itself requires) issues no request and gets no row. During the shadow period (`shadow` true) and while detection is off (`enabled` false) the Devices list shows no chips, and neither does Home: there is no row, and the source status line says "log findings are in shadow" or "log detection is off", never a count. Devices whose chip is `UNKNOWN` (coverage not proven) are not findings and not clean: they are not counted in the row, only named in its detail line ("N devices have an UNKNOWN log state"), so the Devices list's UNKNOWN filter stays the place to read them. A truncated answer (the server's read bound) makes the per-device counts partial: the row says "at least N", and the status line says the read reached its limit even when nothing is listed. The chips answer carries only `device_id`; a device the overview's device list does not carry is counted but not named (the detail says so), and an id is never shown in its place. A body that is not a chips answer (a missing `enabled`, `shadow`, `truncated` or `chips`, a chip without a known `state`, or a `FINDINGS` chip without a `LogFindingSeverity` word) is the UNKNOWN row "The log findings could not be read" (source rank 27); a refused or skipped read gives nothing. The row links to the Devices list with the existing `log=critical` (when a CRITICAL exists) or `log=attention` address filter; no route is added.

Rule 21 (added 2026-12-09, backlog `overview_attention__log_pipeline_row`; PO priority 2, log anomaly detection that works end to end, `LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md` sections 2, 7.4 and 9): **its severity (Review) and rank are an engineering default awaiting the Product Owner's word, not a Product Owner decision.** Rule 20 says which devices have an open finding; it says nothing when the engine itself is blind, and an indexer that stopped looks exactly like a quiet fleet. The design says that must never be hidden ("coverage is shown, never hidden"), and until now only the Administration pipeline panel said it, which an operator opens only when they already suspect a problem. The row adds the one read that panel already makes and no other request, once per Home load, no polling. "Stuck" is derived from the server's own pass cadence (`pass_minutes`), so the row introduces no new fixed minutes: the multiplier (12) is one named constant in `attentionRules.ts` (`STUCK_PASS_MULTIPLIER`), an engineering default; exactly 12 passes is not stuck, one minute more is. With chunks waiting but no indexed chunk at all (`newest_indexed_age_minutes` null) the age is not known, so there is no row and the status line says that whether the indexer has stopped is not known. A body that lacks a field, has a state word outside `OFF` / `INDEXING` / `COMPLETE` / `NO_CHUNKS`, a status word outside the closed list, or the server's own state `UNKNOWN`, is the UNKNOWN row "The log detection indexer state could not be read" (source rank 28), never a zero; a refused (403) or skipped read gives nothing. The row never says healthy, ok or complete: a chunk that was not read is a device-day that is not evaluated. Entitlement and link by role: the read needs the Operations module (`SYSTEM_LOG_READ`) and a link the session can follow. A session that can read Administration (`can_read_administration`, the administrator-only pages) gets the link to Administration › Notifications and logging › Log detection pipeline (`?screen=administration&tab=platform&section=log-detection-pipeline`), where the per-status table is; a session that cannot gets the Devices list (it needs the Inventory module, or without module entitlements the Devices and PacketAnalysis planes) and the row's detail says the table is under Administration, which that session cannot open. A session that can follow neither link issues no request and gets no row; the module list of the Administration pages is not an entitlement, so Operations alone is enough for an administrator.

Rule 22 (added 2026-12-09, backlog `overview_attention__script_runs_row`; PO priority 1, the script execution module, `SCRIPT_EXECUTION_CONTRACT.md` sections 3.3, 3.4 and 3.6): **its severity (Review) and rank are an engineering default awaiting the Product Owner's word, not a Product Owner decision.** Script Execution exists to run operator scripts unattended on a schedule; when a scheduled run fails or times out, or the runner is not there at all, until now only the script list's "Last run" pill and a run-end notification that may be switched off per script said so, and rule 7 counts device jobs only. The row adds the one read that screen already makes and no other request, once per Home load, no polling, and no route, setting or device command. It reads only the latest FINISHED run per script (`last_run_outcome`, `last_run_at`; both null while no run finished, which the contract never invents): a script that ran again since is judged by that run, so the row says "latest run", and its age is the age of that evidence (the oldest of the listed runs, "since"), never "now". Disabled scripts are never counted (the source status line says "N disabled scripts are not counted"); an enabled script with no finished run is not a failure and is named only as "N enabled scripts have no finished run yet", never as fine. The runner row needs both a runner that is not available and at least one enabled script with a schedule: with nothing scheduled the status line says the runner is not available but no enabled script has a schedule, and there is no row. The row never says a script works, is healthy, ok or passing: a script without a finished failure is simply not listed. A body that lacks `scripts` or a boolean `runner_available`, an item without `script_id` or `enabled`, an outcome word outside `SUCCESS` / `FAILURE` / `TIMED_OUT` (the contract's closed list; a new word is unreadable until this build learns it, never "no failure"), an outcome without a readable time or the reverse, an enabled script whose `schedule` is neither null nor text, or a failure without a name, is the UNKNOWN row "The script run state could not be read" (source rank 29), never a zero; a refused (403) or skipped read gives nothing. Entitlement: the read and the link are both Operations, so a session without the Operations module issues no request. The masked persona sees the masked script names the server sends; the row never prints a script id. The two rows have two keys (`script-runs-runner`, `script-runs`) so each is addressable, and `AttentionRow.order` keeps the runner row first inside rank 22.

Rule 23 (added 2026-12-10, backlog `policy_change_event_trigger__home_source_row`; PO priority 4, the event-trigger pilot, `POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md` sections 7.1 and 7.2): **its severity (Review) and rank are an engineering default awaiting the Product Owner's word, not a Product Owner decision.** The design says a dead pipeline "must raise attention within minutes"; until now only Operations › Event trigger said that the receiver could not bind its port, the dedupe key was missing or an enrolled MDS / Domain exporter had gone silent. The row adds the one read that screen already makes and no other request, once per Home load, no polling, and no route, setting, device command or gate row. It carries counts and fixed words only, never a source name, reference or address, and no number comes from a time: the silence thresholds are the server's (`livenessState`) and the browser decides nothing from a timestamp (PO 2026-12-02, no new operational constant). `PASSIVE_NO_HEARTBEAT` is "liveness not measurable", named in the source status line and never counted as a fault; a source `NOT_ENROLLED` is not counted at all. The row never says the feed is healthy, and it always says that scheduled collection stays the fallback. Fail-closed: a body that lacks `sourceStatusAvailable`, `sources` or `sourcesMore`, a source with a liveness word outside the closed list (the seven words of section 7.1 plus `UNKNOWN`), or a receiver with a problem word outside `NONE` / `NOT_CONFIGURED` / `BIND_FAILED` / `DEDUPE_KEY_MISSING`, is the UNKNOWN row "The event feed state could not be read" (source rank 30), as is a failed read; with no fault proven, a server that could not read the enrolled sources, a missing receiver or a source whose liveness is `UNKNOWN` is the UNKNOWN row "The event feed state could not be fully read: ..." and never "all well" (when a fault row exists these reasons go to the status line). A refused (403) or skipped read gives nothing, so a session without the Operations module issues no request.

Thresholds as settings (2026-12-08, backlog `overview_attention__thresholds_as_settings`, PO rule 2026-12-02 01:00 "configurable, not
constant"): the numbers in rows 6, 10, 11 and 15 are the **defaults** of three whole-day operator settings, V362
`overview_attention_settings`: `backup_stale_days` 1 to 90 (7), `license_soon_days` 1 to 59 (30), `change_window_days` 1 to 31 (7).
The "watch" band stays "soon + 1 to 60 days"; the 60 is the Lifecycle screen's own window, not a setting. Administration > Home attention
and the CLI `overview-attention-settings` / `overview-attention-settings-set` (security_admin, audited); the list prints the number in
force and says "default thresholds in use" when the settings cannot be read.

Rule 16 (zone matrix, `docs/design/ZONE_MATRIX_CONTRACT.md` section 7.2, FROZEN): the sentence, "at least N" and the
`exact` flag are the server's and are never recomputed in the browser; a staleness threshold shown in the row is labelled
interim (PO 2026-11-23, `PO_DECISION_RECORD_2026_11_23_P1_MIDDAY_ANSWERS.md` answer 1). **Its severity mapping and rank
are an engineering default awaiting the Product Owner's word, not a Product Owner decision** (the Product Owner approved
only the three points of section 7 below). An unreadable summary is the UNKNOWN row "The zone matrix summary could not be
read" (source rank 24); a refused or skipped read gives nothing.

Rules 17 and 18 (added 2026-12-08, backlog `overview_attention__failover_incident_and_ended_schedule`): **their severity and
rank are an engineering default awaiting the Product Owner's word, not a Product Owner decision** (PO priorities: failover 5,
time / schedule objects 3). Rule 18 counts what the server counts: `ended` is the number of rules whose stored schedule has
ended, whether or not the rule is enabled (the hygiene finding is raised for disabled rules too), so the row does not say
"enabled". When the hygiene summary does not claim the ended / ending split (some analysed container did not carry it, or none
is analysed yet) the field is absent: that is UNKNOWN, not zero, so there is no row and the source status line says the
schedule split is not available. An unreadable incident list is the UNKNOWN row "The failover incidents could not be read"
(source rank 25); an unreadable hygiene summary is "The policy hygiene summary could not be read" (source rank 26); a refused
or skipped read gives nothing. The hygiene tab cannot yet be opened on the expired class from an address, so the link opens
Policy › Hygiene.

Thresholds are constants beside the rules (`BACKUP_STALE_DAYS = 7`, `LICENSE_SOON_DAYS = 30`,
`LICENSE_WATCH_DAYS = 60`, `CHANGE_WINDOW_DAYS = 7`); the read-age edges are the product's one freshness scale
(`shell/freshness.ts`: 24 h / 72 h). Only enrolled devices (the estate list) count; lifecycle rows for other devices
are ignored.

**Not built (no data or endpoint today):**
- *Compliance regressions* (a check that passed and now fails): the only PASS→FAIL comparison is inside the mail
  notifier; `compliance_evaluation` keeps the latest result only. Needs a stored history first.
- *Failed scheduled collections* as distinct from manual ones: the jobs API cannot tell them apart (scheduled jobs are
  marked only by a `system:` actor fingerprint). The `failed-jobs` row covers both and says so.
- *"New" advisories*: the feed had its first load on 2026-11-13, so "new" would mean "all". Rows say "matching".

## 4. Roles

A row is shown only if the user can open its target screen:
- the target's product plane must be in the session's `permissions` (the same check the navigation uses:
  Devices for Devices and Lifecycle, Compliance for Compliance, Policy for Changes — the change feed endpoint needs
  `POLICY_READ`); Backups and Operations need no plane;
- a source the server refuses (403, e.g. `CP_FAILOVER_READ` for a backup admin) contributes no rows and no UNKNOWN
  row; a source that fails otherwise contributes one UNKNOWN row ("Lifecycle facts could not be read");
- a source whose target plane is not granted is not even read (the change feed for a viewer).
A session with no plane list (tests, previews) is unrestricted, as in the navigation.

## 5. Data path

No new endpoint. The Overview already reads `/api/v2/overview`, `/devices`, `/api/v2/cp-failover/summary` and
`/compliance/controls`; it adds `/api/v2/lifecycle` and, for the Policy plane only, one page of
`/api/v2/changes/feed`. One backend change: `estate.devices[]` gains `backup_target` and `last_backup_at` (the newest
live backup archive), read in the query the estate already runs. Read-only; no device command; no DB write.

## 6. Empty state

"Nothing needs attention." with "Evaluated HH:MM from N sources" and, when any source was restricted or UNKNOWN,
which ones. Never green: an empty list over stale data says "Figures reflect reads older than 24 h" (the existing
stale-evidence banner).

## 7. PO answers (2026-11-13)

1. Group per finding or one row per device? **Per finding.**
2. Severity of an expired license / subscription / support contract? **Review.**
3. Backup staleness? **7 days** (not tied to the backup schedule).
