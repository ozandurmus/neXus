# Check Point MDS Policy Collection — Root-Cause Analysis for `INVALID_OR_INCOMPLETE_RESPONSE` on Access-Rulebase Pages (2026-12-16)

## Status

`DRAFT` — root-cause investigation, persisted rejection telemetry specification, and fix options (2026-12-16).
This document records read-only root-cause evidence and the schema-free rejection telemetry added in `worker-policy`. It **does not** authorize any network-device command, frequency, retry-rule, or capability-gate change.

## 1. Problem Statement and Live Evidence (Counts Only)

On 2026-12-16 the Policy screen reported:

> `1 unit: The reply was invalid or incomplete. (INVALID_OR_INCOMPLETE_RESPONSE)`

for the Check Point Multi-Domain Server (MDS) policy source. Product Owner direction (2026-12-16): **find the cause first**; make **no** retry, command, frequency, or gate change (`cp_policy_access_rulebase_uid` keeps `retry_rule: "once on timeout with limit 50"`, `cp_policy_access_rulebase_uid_hits` keeps `retry_rule: "none"`).

Sanitized live orchestrator evidence (counts and opaque relationships only):

- **Window**: 10 days ending `2026-12-16`.
- **Affected jobs**: `9` policy-collection jobs finished with `jobs.terminal_reason` starting with `PARTIAL_SNAPSHOT`, all on **one** Check Point MDS source across **5** distinct policy targets/units.
- **Command correlation**: **Most** of the 9 `PARTIAL_SNAPSHOT` runs failed on a command carrying `show-hits true` (`gate = 3`, `cp_policy_access_rulebase_uid_hits` / `cp_policy_access_rulebase_hits`).
- **Latest occurrence**: `2026-12-16 09:00 UTC` (`12:00 Europe/Istanbul`), failing page `offset=600 limit=100` of one access layer with `layerDomainType=domain` and `show-hits true`.
- **Log availability**: The `worker-policy` pod restarted after `09:00 UTC`, so container stdout/stderr logs from that run were lost before inspection.

---

## 2. Exhaustive Audit of Gate 1–3 Checks Yielding `INVALID_OR_INCOMPLETE_RESPONSE`

### 2.1 Scope of Gates 1–3 vs. `validatePreflight`

In `CheckPointPolicyCollector`:

- `gate = 1`: `show-access-rulebase` (by layer UID or layer name), `limit 100`.
- `gate = 2` (and `CpPolicyGates.NAT_BY_UID = 10`, normalized to `gate = 2` inside `read()`): `show-nat-rulebase` (by package name or package UID), `limit 500`.
- `gate = 3`: `show-access-rulebase ... show-hits true`, `limit 100` (enabled when `PolicyHitGates.enabled(gates, true)` is `true`).
- `validatePreflight(root, field)` (`CheckPointPolicyCollector.java:1076-1091`) runs **only** when `gate <= 0 || gate == CpPolicyGates.PACKAGES_50` (`show-domains` and `show-packages`). It **never** executes on gates 1–3.
- `CheckPointPolicyMapper.map(...)` (`CheckPointPolicyMapper.java:84-120`) throws `IllegalArgumentException` on offline assembly errors, which `PolicyCollectionTrace.reason(...)` formats as `FAILED_IllegalArgumentException` — **never** `INVALID_OR_INCOMPLETE_RESPONSE`.

Therefore, `INVALID_OR_INCOMPLETE_RESPONSE` on an access or NAT rulebase unit originates **exclusively** from the 19 checks below in `CheckPointPolicyCollector` and `CpPolicyParallelCollection`.

### 2.2 Complete Gate 1–3 Rejection Check Inventory

| # | Persisted Check Token | Location | Exact Trigger Condition | Broken Reply vs. Product-Side Expectation | Gate 3 (`show-hits true`) Recovery Path |
|---|---|---|---|---|---|
| 1 | `NON_JSON_BODY` | `CheckPointPolicyCollector.jsonBody` (`:1064-1074`) | Output (after stripping BOM and pure text banner lines without `{` or `[`) does not start with `{` or `[` (e.g., empty stdout, plain-text CLI error, or HTML `502 Bad Gateway` from internal Apache proxy). | **Broken reply** (transport/daemon/proxy non-JSON output). Note: if `exitStatus != 0`, `read()` upgrades outer reason to `EXIT_<n>`. | Same-offset retry once on `gate = 3` -> `fallbackHits` to `gate = 1` (drops `show-hits true`). |
| 2 | `JSON_PARSE` | `CheckPointPolicyCollector.read` (`:1001, 1050-1060`) | `ObjectMapper.readTree` throws `IOException`: truncated JSON (`JsonEOFException` -> `eof=true`), syntax error, trailing tokens (`FAIL_ON_TRAILING_TOKENS`), or duplicate object keys (`STRICT_DUPLICATE_DETECTION`). | **Broken reply** (`eof=true` proves mid-stream truncation; `eof=false` proves malformed/trailing bytes). If `exitStatus != 0`, outer reason becomes `EXIT_<n>`. | Same-offset retry once on `gate = 3` -> `fallbackHits` to `gate = 1`. |
| 3 | `NON_OBJECT_ROOT` | `CheckPointPolicyCollector.read` (`:1025`) | Valid JSON root is not an `OBJECT` (e.g., `[]`, `"..."`, `null`). | **Broken reply** (Management API `show-access-rulebase` / `show-nat-rulebase` root is always a JSON object). | Same-offset retry once on `gate = 3` -> `fallbackHits` to `gate = 1`. |
| 4 | `API_ERROR` | `CheckPointPolicyCollector.read` (`:1002-1023`) | Root JSON object has `"code"` or (`"message"` without `"objects"`/`"packages"`/`"rulebase"`) on access gates `1` or `3`, excluding `generic_err_object_field_not_unique` (`LAYER_NAME_AMBIGUOUS` / `VENDOR_NAME_NOT_UNIQUE`) and session/lock strings (`API_SESSION_PRESSURE`). (Gate `2` throws `API_RESPONSE_ERROR` instead.) | **Vendor API error reply** mapped to `INVALID_OR_INCOMPLETE_RESPONSE` on access reads specifically to preserve access-page retry/fallback (see comment at `:1018-1020`, e.g. Check Point `generic_internal_error` / `"Timeout was reached"` per SK178284/SK121475). | Same-offset retry once on `gate = 3` -> `fallbackHits` to `gate = 1`. |
| 5 | `PAGE_OFFSET` | `CheckPointPolicyCollector.read` (`:1028-1029`) | Internal invariant: gate 1–3 command lacks ` offset '<digits>' `. | **Product-side internal invariant** (`MgmtCliCommands` always emits ` offset '<n>'`). | Same-offset retry once -> `fallbackHits` to `gate = 1`. |
| 6 | `PAGE_SCHEMA` | `CheckPointPolicyCollector.pageTotal` (`:837-842`) | `rulebase` is not an array; `total` is missing/non-integral/overflows `int`; or `objects-dictionary` is not an array (except when `offset == 0 && total == 0 && rulebase.isEmpty() && !page.has("objects-dictionary")`). | **Broken reply** (or undocumented omission of `objects-dictionary` on a non-empty page when `use-object-dictionary true` was requested). | Same-offset retry once -> `fallbackHits` to `gate = 1`. |
| 7 | `LAYER_UID` | `CheckPointPolicyCollector.pageTotal` (`:843-845`) | On gates `1` or `3` with known `layerUid`, response top-level `uid` is missing, blank, or `!= layerUid`. | **Broken/mismatched reply** (wrong layer or missing layer UID header). | Same-offset retry once -> `fallbackHits` to `gate = 1`. |
| 8 | `DICTIONARY_OBJECT_UID` | `CheckPointPolicyCollector.pageTotal` (`:846-848`) | Any item in `objects-dictionary` has missing, non-textual, or blank `uid`. | **Broken reply** (every Check Point dictionary object carries a UUID `uid`). | Same-offset retry once -> `fallbackHits` to `gate = 1`. |
| 9 | `TOTAL_CHANGED` | `CheckPointPolicyCollector.pageTotal` (`:849-850`) | `total < 0` or (`expectedTotal != -1 && expectedTotal != total`): a later page reports a `total` different from page `offset=0` of the current pass. | **Product-side multi-page snapshot consistency expectation** across independent stateless `mgmt_cli -r true` calls (triggered when rules are added/deleted between page 0 and page `offset`, or if MDS `show-hits` `total` varies across offsets). | **NO same-offset retry and NO `fallbackHits` to `gate = 1`!** Restarts `gate = 3` from `offset=0` up to `MAX_LAYER_RESTARTS = 2` (3 passes total), then **fails directly with `show-hits true` still in the failure reason**. |
| 10 | `EMPTY_PAGE_RANGE` | `CheckPointPolicyCollector.pageTotal` (`:851-855`) | `total == 0` when `offset != 0`, `rulebase` is non-empty, `from` is present and not `0` or `1`, or `to` is present and not `0`. | **Broken reply** (or layer emptied completely to `0` rules only if `expectedTotal` was `-1`, which cannot happen at `offset > 0`). | Same-offset retry once -> `fallbackHits` to `gate = 1`. |
| 11 | `PAGE_FROM` | `CheckPointPolicyCollector.pageTotal` (`:856-857`) | `total > 0` and (`from`/`to` missing or non-integral, `to` overflows `int`, or `from != offset + 1`). | **Broken reply** (or vendor returning `from=0, to=0` when an offset lands past a concurrently shrunken range while `total` was somehow unchanged). | Same-offset retry once -> `fallbackHits` to `gate = 1`. |
| 12 | `PAGE_TO` | `CheckPointPolicyCollector.pageTotal` (`:858-859`) | `total > 0` and (`to <= offset`, `to > total`, or `to - offset > 100` on gates 1/3 or `> 500` on gate 2). | **Broken reply** (pagination bounds violation). | Same-offset retry once -> `fallbackHits` to `gate = 1`. |
| 13 | `RULEBASE_NESTING` | `ruleCount` (`:730`), `inline` (`:737`), `ruleUids` (`:876`) | `rulebase` (top-level or nested on an `access-section` node carrying `"rulebase"`) is not a JSON array (e.g. `"rulebase": null`) or nesting depth `> 32`. | **Broken reply or edge vendor shape** if Check Point ever emits `"rulebase": null` instead of `[]` on an empty `access-section`. | Same-offset retry once -> `fallbackHits` to `gate = 1` (except post-assembly `inline()` in serial mode). |
| 14 | `NESTED_RULE_COUNT` | `CheckPointPolicyCollector.pageTotal` (`:860`) | Sum of leaf rules `ruleCount(page.path("rulebase"))` `!= to - offset`. | **Product-side expectation matching standard Check Point semantics**: `from`/`to`/`total` count leaf rules inside `access-section` wrappers (`check-point.json` fixture: 1 section + 2 rules -> `from=1, to=2, total=2`). Would trigger if an empty `access-section` (`"rulebase": []`) were counted in `to - offset` by a specific MDS build. | Same-offset retry once -> `fallbackHits` to `gate = 1`. |
| 15 | `DUPLICATE_RULE_UID` | `ruleUids` (`:879`), `pass` (`:811-814`), `CpPolicyParallelCollection.page` (`:357`) | A leaf rule `uid` repeats within one page or across two different page offsets of the same layer pass. | **Product-side snapshot consistency expectation**: a concurrent rule move/reorder across a 100-rule boundary (or +1 insert and -1 delete before `offset`) keeps `total` constant while shifting an earlier rule UID onto page `offset`! | Same-offset retry once (usually repeats the duplicate!) -> `fallbackHits` to `gate = 1` (fresh read from `offset=0` without hits). Fails unit only if `gate = 1` also experiences a shift during its pass. |
| 16 | `PAGE_END` | `CpPolicyParallelCollection.page` (`:353`) | Parallel mode (`maxSessions > 1`) only: slice `[offset, end)` (`end > 0`) receives `to > end`. | **Product-side parallel pagination bug on short intermediate pages**: `pageTotal` allows `to < offset + 100`, and line 366 fills the gap via `enqueue(layer, to, end)` using fixed `limit 100`; if MDS returns 100 rules (`to = offset_gap + 100 > end`), `PAGE_END` deterministically rejects the reply! | Same-offset retry once -> `fallbackHits` to `gate = 1` (fails unit if `gate = 1` also returns a short intermediate page). |
| 17 | `INLINE_LAYER_UID` | `CheckPointPolicyCollector.inlineUid` (`:747-755`) | Rule carries `"inline-layer"` whose value is neither a non-blank string UID nor an object with a non-blank string `"uid"` (e.g., `"inline-layer": null`). | **Product-side schema expectation** (both string UID with `use-object-dictionary true` and inline object `{"uid":...}` are supported; `null` or `{}` is rejected). | In parallel mode on final page: retry once -> `fallbackHits` to `gate = 1`. In serial mode (`access` post-`pages`): fails layer directly. |
| 18 | `PAGE_CAP` | `pass` (`:823-824`), `CpPolicyParallelCollection.enqueue` (`:345`) | More than `MAX_PAGES = 200` page reads issued for one layer (`> 20,000` access rules at 100/page, or repeated short pages). | **Product-side safety cap** (`MAX_PAGES = 200`). | Parallel: `fallbackHits` to `gate = 1` (which also hits `MAX_PAGES` if layer has `> 20,000` rules). Serial: fails layer. |
| 19 | `LAYER_CAP` | `access` (`:667-670`), `CpPolicyParallelCollection.addLayer` (`:336`) | More than `MAX_PAGES = 200` distinct root + inline access layers in one policy package. | **Product-side safety cap** (`MAX_PAGES = 200`). | Fails layer / package. |

---

## 3. Telemetry Audit and Newly Persisted Per-Job Rejection Telemetry

### 3.1 Audit of Existing Telemetry (Before This Change)

| Plane | What Was Recorded Previously | Why `2026-12-16 09:00 UTC` Lost the Rejecting Cause |
|---|---|---|
| **Worker container logs (`System.Logger` `WARNING`)** | `rejectedRulebase` logged `invalid rulebase bytes=<n> endedMidJson=<bool> exitCode=<int> STRUCTURE ... apiCode=<code> layerDomainType=<type> sections=<n> rules=<n> check=<check>`. | Ephemeral pod stdout/stderr; lost immediately when the `worker-policy` pod restarted. Also: post-`read()` callers passed `""` (`bytes=0`), `inlineUid`/cap throws bypassed `rejectedRulebase`, and `API_ERROR` / `NON_JSON_BODY` / `NON_OBJECT_ROOT` / `DICTIONARY_OBJECT_UID` were all lumped into `check=SCHEMA_OR_MAPPING`. |
| **Job transcript artefact (`jobs.transcript_artefact_ref`)** | Encrypted gzip JSONL stored via `FileArtefactStore` containing the same `invalid rulebase ...` note and step notes. | 1. `JobTranscriptController` returns `403 FORBIDDEN` to the mandatory `aiview` (`replay_viewer`) inspection persona (`AGENTS.md` AIView law).<br>2. Encrypted binary blob on filesystem PVC — not queryable from orchestrator/SQL.<br>3. Best-effort write (`POLICY_TRANSCRIPT_NOT_STORED` swallowed if artefact quota refuses storage). |
| **`job_steps` table** | **Nothing** (`0` rows). `PolicyCollectionJobExecutor` does not write to `job_steps`. | Unused by policy collection. |
| **`job_step_attempt` table** | 1. Per-page `POLICY_PROGRESS_<total>` rows: marked `outcome='MATCHED'` whenever `transport.execInteractive` returned `ExecResult.Completed` — **even when the JSON reply was rejected!**<br>2. `recordGaps` (`step_index = -1..-N`): `POLICY_PROGRESS_GAP_INVALID_OR_INCOMPLETE_RESPONSE` (drives UI `unitFailureCodes`; carries no check name).<br>3. `recordRun` (`step_index = -10000..-10000-D`): `POLICY_RUN_*` and `POLICY_DOMAIN_*` only. | No rejecting check name, exit code, JSON EOF flag, or response size bucket was ever written to `job_step_attempt`. |
| **`jobs.terminal_reason` & `policy_snapshot` `failures[].reason`** | `PARTIAL_SNAPSHOT <layerRef>: mgmt_cli ... offset=600 limit=100 layerDomainType=domain target=<uuid>: INVALID_OR_INCOMPLETE_RESPONSE` (exposed to AIView via `/api/v2/jobs` through `PrivacyMaskingResponseBodyAdvice`). | Carried command template, `offset`, `limit`, `layerDomainType`, and opaque `target` UUID, **but omitted `check`, `exit`, `eof`, and `size`**. |

### 3.2 Persisted Sanitized Telemetry Added in This Change

Without any database migration, device-command change, or UI `unitFailureCodes` change, every Gate 1–3 `INVALID_OR_INCOMPLETE_RESPONSE` page rejection now persists sanitized diagnostics in **two** durable, AIView-safe places:

1. **Ledgered `job_step_attempt` rows (`step_index <= -20000`, `PolicyCollectionJobExecutor.REJECT_RECORD_STEP`)**:
   - Written by `PolicyCollectionJobExecutor.recordRun(...)` on **both** normal/partial completion and exception exits for Check Point runs (zero rows added when no page was rejected).
   - Format (closed uppercase ASCII tokens and counts only, never raw output text or object names):
     ```text
     POLICY_CP_REJECT_<CHECK>_EXIT_<EXIT>_EOF_<TRUE|FALSE>_SIZE_<BUCKET>_COUNT_<N>
     ```
   - Vocabulary constraints (`PolicyCollectionTrace.RulebaseReject`):
     - `<CHECK>`: closed identifier matching `[A-Z][A-Z0-9_]{0,39}` from the 19-check table above (fallback `SCHEMA_OR_MAPPING`; bounded to `MAX_REJECT_KINDS = 32` distinct tuples per job with `OVERFLOW`).
     - `<EXIT>`: `0`..`255`, `NEG`, or `GT255`.
     - `<EOF>`: `TRUE` iff Jackson threw `JsonEOFException` (mid-JSON stream truncation), else `FALSE`.
     - `<BUCKET>`: closed byte-length bucket — `NONE` (post-assembly/cap check without single-page payload), `0B`, `1B_256B`, `257B_4K`, `4K_64K`, `64K_256K`, `256K_1M`, `GT_1M`.
     - `<N>`: exact occurrence count of that tuple across all worker threads during the job (including transient rejections that later recovered via retry, `fallbackHits`, or `TOTAL_CHANGED` restart).

2. **Annotated `CollectionFailure.reason` and `jobs.terminal_reason`**:
   - Placed immediately before ` target=<uuid>: INVALID_OR_INCOMPLETE_RESPONSE` so `PolicyPrivacy.safeReason` (`target=(...)(?=: )`), `recordGaps` (`POLICY_PROGRESS_GAP_INVALID_OR_INCOMPLETE_RESPONSE`), and all suffix checks remain unchanged:
     ```text
     PARTIAL_SNAPSHOT <layerRef>: mgmt_cli -r true -d <DOMAIN> -f json show-access-rulebase uid <UID> details-level full use-object-dictionary true limit 100 offset <OFFSET> show-hits true offset=600 limit=100 layerDomainType=domain check=<CHECK> exit=<EXIT> eof=<true|false> size=<BUCKET> target=<uuid>: INVALID_OR_INCOMPLETE_RESPONSE
     ```
   - Visible directly in `/api/v2/jobs` under `aiview` (`PrivacyMaskingResponseBodyAdvice`) and in `jobs.terminal_reason` across pod restarts.

### 3.3 AIView-Safe Verification Query for the Next Occurrence

```sql
SELECT j.job_id,
       j.finished_at,
       j.terminal_reason,
       s.step_index,
       s.gate_id
  FROM jobs j
  LEFT JOIN job_step_attempt s
    ON s.job_id = j.job_id
   AND s.step_index <= -20000
 WHERE j.job_type = 'policy_collect'
   AND (j.terminal_reason LIKE 'PARTIAL_SNAPSHOT%' OR s.step_index IS NOT NULL)
 ORDER BY j.finished_at DESC, s.step_index DESC;
```

How to read the persisted tuple on the next occurrence:

| Observed `POLICY_CP_REJECT_*` Tuple | Meaning |
|---|---|
| `..._TOTAL_CHANGED_EXIT_0_EOF_FALSE_SIZE_64K_256K_COUNT_3` | Layer `total` changed between `offset=0` and `offset=K` on all 3 passes (`1 + MAX_LAYER_RESTARTS`) while `show-hits true` was active. |
| `..._DUPLICATE_RULE_UID_EXIT_0_EOF_FALSE_SIZE_64K_256K_COUNT_...` | Concurrent rule move/insert+delete shifted a rule UID across a 100-rule page boundary without changing `total`. |
| `..._API_ERROR_EXIT_0_EOF_FALSE_SIZE_1B_256B_COUNT_4` | Check Point Management API returned a JSON error object (`{"code":...,"message":...}`) on both `gate = 3` attempts and both `gate = 1` fallback attempts. |
| `..._NON_JSON_BODY_EXIT_0_EOF_FALSE_SIZE_1B_256B_...` or `_257B_4K_` | Internal Apache/CPM proxy returned HTML/plain-text error (e.g. `502 Bad Gateway`) or banner text without JSON; `EXIT_0` occurs because interactive PTY prompt framing does not capture `$?`. |
| `..._JSON_PARSE_EXIT_0_EOF_TRUE_SIZE_...` | `mgmt_cli` stdout truncated mid-JSON before the shell prompt returned. |
| `..._PAGE_END_EXIT_0_EOF_FALSE_SIZE_...` | MDS returned a short intermediate page (`to - offset < 100` before `total`), triggering the parallel slice-end bug in `CpPolicyParallelCollection`. |
| `..._NESTED_RULE_COUNT_EXIT_0_EOF_FALSE_SIZE_...` | Leaf rule count in `rulebase` differed from `to - offset` (e.g. an `access-section` shape whose header was counted in `to - offset`). |

---

## 4. Ranked Candidate Root Causes with Evidence

### Rank 1 (High Confidence — Deductively Proven for `show-hits true` Terminal Reasons): `TOTAL_CHANGED` Across 3 Passes Under `show-hits true` + Breadth-First Parallel Queueing

**Deductive proof from repository source:**

1. `" show-hits true"` is appended **only** when `gate == 3` (`CheckPointPolicyCollector.java:679-680`, `CpPolicyParallelCollection.java:338-339`).
2. In **both** serial mode (`CheckPointPolicyCollector.java:681-686`) and parallel mode (`CpPolicyParallelCollection.java:113-121, 155-159`), **every** non-fatal `gate = 3` failure *except* `totalChanged(error)` (`PageRejected("TOTAL_CHANGED")`):
   - retries once at the same offset (`attempt 0 -> 1`), and
   - if that retry also fails, **unconditionally executes `fallbackHits(layer)`**, switching the layer to `gate = 1` (removing `" show-hits true"`), clearing `layer.pages`, and re-reading from `offset=0`!
3. Consequently, **no check other than `TOTAL_CHANGED`** (or a job-fatal abort such as `JOB_DEADLINE` / `LEASE_LOST`, which fails the whole job rather than producing a 1-unit `PARTIAL_SNAPSHOT ... : INVALID_OR_INCOMPLETE_RESPONSE`) can ever leave `show-hits true` inside a `PARTIAL_SNAPSHOT ... : INVALID_OR_INCOMPLETE_RESPONSE` `terminal_reason`!
4. Therefore, the `2026-12-16 09:00 UTC` failure (`show-hits true offset=600 limit=100 layerDomainType=domain ... : INVALID_OR_INCOMPLETE_RESPONSE`) and all other runs among the 9 whose `terminal_reason` carried `show-hits true` **provably failed `TOTAL_CHANGED` (`total < 0 || (expectedTotal != -1 && expectedTotal != total)`) across all 3 passes (`1 + MAX_LAYER_RESTARTS`)**.

**Why `show-hits true` + `CpPolicyParallelCollection` amplifies `TOTAL_CHANGED` at `offset=600`:**

- **Stateless per-page login (`mgmt_cli -r true`)**: Every 100-rule page executes an independent `mgmt_cli -r true -d '<DOMAIN>' -f json show-access-rulebase ...` command over the persistent SSH shell (`MgmtCliCommands.java:36-41`). Unlike pinning a session token to a single published revision, `-r true` logs in fresh on every page and sees the latest published domain database at that wall-clock instant.
- **Heavy MDS hit-count join on `show-hits true`**: Per Check Point `SK178284` / `SK181397` and `docs/design/POLICY_INSIGHTS_S7_CP_HITCOUNT_VENDOR_RESEARCH_2026_12_16.md`, `show-access-rulebase` with `details-level full`, `use-object-dictionary true`, and `show-hits true` joins rule definitions against the management hit-count database on every page, stretching per-page latency from sub-second/few-seconds to tens of seconds on large domains.
- **Breadth-first FIFO queue stretching in `CpPolicyParallelCollection` (`maxSessions = 4` default)**:
  - `enqueue(Layer, offset, end)` (`CpPolicyParallelCollection.java:344-348`) appends work to the **tail** of `pending` (`pending.add(...)`), whereas only `retryPage` uses `pending.addFirst(...)` (`:116`).
  - When `show-packages` finishes across domains, `offset=0` for **every** access layer and NAT rulebase of **every** non-reused package is queued first.
  - Once `offset=0` of a 700+ rule layer completes and sets `layer.total`, its remaining pages (`offset=100, 200, ..., 600`) are appended to the **back** of `pending` — behind all other queued packages and layers on the MDS!
  - Even worse, when `offset=600` hits `TOTAL_CHANGED`, `restartOrFail` (`:403-411`) sleeps only `3000 ms` (`UI2_POLICY_CP_LAYER_RESTART_BACKOFF_MS`) and appends the restarted `offset=0` to the **back** of `pending` again, stretching a single layer's 3 passes across **many minutes** of daytime MDS publishing activity.
- **Why `09:00 UTC` (`12:00 Europe/Istanbul`, peak daytime editing) ran `show-hits true`**:
  - Scheduled runs at `12:00 Istanbul` request `Mode.CHANGED_ONLY` (`PolicyCollectionJobExecutor.java:50-53`), **but** `CpChangedOnlyDomains` defaults to a single trial domain unless `UI2_POLICY_CP_CHANGED_ONLY_DOMAINS=*`, and even for opted-in domains any domain with `READ_SIGNAL_CHANGED` (an active daytime publish!) or `READ_NO_COMPLETE_PREVIOUS` (because an earlier run was `PARTIAL_SNAPSHOT`!) is read in full — using `gate = 3` (`show-hits true`) whenever `PolicyHitGates.enabled` is `true`.
- **Sub-hypothesis 1b (`UNKNOWN` vendor behavior to watch in telemetry)**: Whether Check Point MDS `show-access-rulebase ... show-hits true` can ever report a differing `total` at high offsets (`offset >= 600`) *without* an intervening domain publish (`show-last-published-session` unchanged) is `UNKNOWN` from vendor documentation. Comparing `POLICY_CP_REJECT_TOTAL_CHANGED_*` against `policy_container_revision` / `[CP_DOMAIN_DECISION]` on the next occurrence will separate concurrent daytime publishing (1a) from internal vendor `show-hits` `total` instability (1b).

### Rank 2 (Medium Confidence — Primary Candidate for Non-`show-hits` Runs): Concurrent Rule Shift Keeping `total` Constant (`DUPLICATE_RULE_UID`) and Shared Restart Budget Across `fallbackHits`

- **Mechanism**: Moving/reordering an existing rule across a 100-rule boundary (or adding 1 rule and deleting 1 rule above `offset=600`) keeps `total` unchanged (`totalChanged == false`), while shifting rule `#600` (already seen on page `offset=500..599`) into position `#601` (`offset=600..699`).
- `pageTotal` / `pass` / `CpPolicyParallelCollection.page` throws `PageRejected("DUPLICATE_RULE_UID")`.
- Unlike `PackagePages` for object listings — which explicitly treats `ListingRejected.CONCURRENT = Set.of("TOTAL_CHANGED", "SHORT_PAGE", "DUPLICATE_UID")` as a restart-from-offset-0 condition (`CheckPointPolicyCollector.java:546`) — rulebase collection **only** restarts on `TOTAL_CHANGED`!
- On `DUPLICATE_RULE_UID`:
  1. Same-offset retry re-reads `offset=600`, gets the exact same shifted rule `#601`, and fails `DUPLICATE_RULE_UID` a second time.
  2. On `gate = 3`, `fallbackHits` drops `show-hits true` and re-reads from `offset=0` on `gate = 1` (silently discarding hit counts for that layer, or failing the layer **without** `show-hits true` if another edit occurs during `gate = 1` — especially because `fallbackHits` does **not** reset `restarts` when `gate = 3` already consumed 1–2 `TOTAL_CHANGED` restarts!).

### Rank 3 (Medium Confidence — Primary Broken-Reply Candidate for Non-`show-hits` Runs): MDS API Timeout/Error JSON (`API_ERROR`) or Reverse-Proxy Non-JSON/Truncated Reply (`NON_JSON_BODY` / `JSON_PARSE`)

- **Transport exit-status masking fact**: `SshExecTransport.execInteractiveRaw` (`SshExecTransport.java:570-589`) executes commands inside a persistent interactive PTY shell synchronized by a random prompt marker, without `$?` capture, and always constructs `new ExecResult.Completed(cleaned, 0)` whenever the prompt returns within `readTimeout` (`300 s`). Thus non-zero `mgmt_cli` exits arrive at `CheckPointPolicyCollector.read()` with `exitStatus = 0`!
- **Vendor evidence (`SK178284`, `SK121475`)**: Under CPM / PostgreSQL / Solr load (especially during concurrent `show-hits true` queries or policy publish/install), Check Point `mgmt_cli -f json show-access-rulebase` can return:
  - HTTP 500 JSON `{"code": "generic_internal_error", "message": "Timeout was reached"}` (before our `300 s` SSH read timeout expires) -> classified on gates 1 and 3 as `API_ERROR` (`INVALID_OR_INCOMPLETE_RESPONSE`), or
  - Apache reverse-proxy HTML `502 Bad Gateway` / truncated JSON -> classified as `NON_JSON_BODY` or `JSON_PARSE` (`eof=true`).
- On `gate = 3`, this retries once, falls back via `fallbackHits` to `gate = 1`, and if the MDS domain remains overloaded during the `gate = 1` retry pair, fails the unit **without** `show-hits true` in `terminal_reason`.

### Rank 4 (Low-to-Medium Confidence — Deterministic Parallel Bug if MDS Emits Short Pages): `PAGE_END` in `CpPolicyParallelCollection`

- `pageTotal` (`:858-860`) intentionally permits a page to return fewer than `100` rules before `total` (`offset < to < total`, `to - offset < 100`) so long as `ruleCount == to - offset`.
- In serial mode (`maxSessions = 1`), `pass` simply sets `offset = to` and continues cleanly.
- In parallel mode (`maxSessions = 4`, production default), `CpPolicyParallelCollection.page` (`:353, 366`) pre-partitions the layer into fixed 100-rule `[next, end)` slices (`[100, 200)`, ..., `[600, 700)`). If `[500, 600)` ever returns 50 rules (`from=501, to=550`), line 366 calls `enqueue(layer, 550, 600)`, which still issues `limit 100 offset '550'`. When MDS returns 100 rules (`from=551, to=650`), `to (650) > end (600)` deterministically fails with `PAGE_END`!

### Rank 5 (Low Confidence for Intermittent Failures): `access-section` / `inline-layer` / `objects-dictionary` Shape Mismatch (`NESTED_RULE_COUNT`, `RULEBASE_NESTING`, `PAGE_SCHEMA`, `INLINE_LAYER_UID`)

- Vendor-documented `access-section` wrappers, `use-object-dictionary true` UID references, string/object `inline-layer` references, and empty layers omitting `objects-dictionary` were all verified against vendor-shaped fixtures in `CpRulebasePageRejectionTelemetryTest` and are **accepted** by both serial and parallel collectors.
- Because the failure is intermittent (`9` runs over 10 days across ~40 scheduled 6-hour windows), a static schema incompatibility on an unchanged layer is ruled out. An `access-section` edge case (`NESTED_RULE_COUNT` if an MDS build counts an empty `access-section` header in `to - offset`, or `RULEBASE_NESTING` if `"rulebase": null`) could only occur transiently when an administrator creates an empty section and later populates or deletes it; the new `NESTED_RULE_COUNT` / `RULEBASE_NESTING` check tokens will immediately prove or eliminate this.

---

## 5. Fix Options and Capability-Gate Impact

Once the next occurrence records its `POLICY_CP_REJECT_<CHECK>_...` row and `check=<CHECK>` terminal reason, select from the options below according to the confirmed check token.

| Option | Target Root Cause (`check=`) | Proposed Change | Command / Frequency / Retry / Gate Impact | Authorization Required |
|---|---|---|---|---|
| **Option A1 — Per-layer depth-first page locality in `CpPolicyParallelCollection`** | `TOTAL_CHANGED` (Rank 1a) & `DUPLICATE_RULE_UID` (Rank 2) | When `offset=0` of a layer completes (or a layer restarts on `TOTAL_CHANGED`), enqueue that layer's remaining `offset=100..N` pages at the **front** of `pending` (depth-first per active layer across the 4 sessions) instead of the tail of `pending` behind every other package/layer on the MDS. Shrinks single-layer multi-page exposure window from many minutes to seconds without changing concurrency (`maxSessions <= 4`). | **None.** Exact same commands, limits, timeouts, retries, and gate rows. | **Within frozen contract** (collector scheduling order only). |
| **Option A2 — Fall back to `gate = 1` (without `show-hits true`) after `gate = 3` exhausts `MAX_LAYER_RESTARTS` on `TOTAL_CHANGED`** | `TOTAL_CHANGED` on `gate = 3` (Rank 1a & 1b) | In `CheckPointPolicyCollector.access` (`:683`) and `CpPolicyParallelCollection.restartOrFail` (`:405`), when `work.gate == 3` exhausts `MAX_LAYER_RESTARTS` on `TOTAL_CHANGED`, invoke `fallbackHits(layer)` with fresh `restarts = 0` instead of failing the policy unit! Plain `gate = 1` reads complete much faster (no hit-count DB join) and avoid any `show-hits` `total` quirk while preserving complete rule/object topology. Matches `gate_registry_fixture.yaml` `cp_policy_access_rulebase_uid_hits` `unsupported_behavior_ref: "UNKNOWN; retain policy without hit metrics"`. | **None.** Uses existing `fallbackHits` from optional `gate = 3` to mandatory `gate = 1`; does not alter `cp_policy_access_rulebase_uid` retry rule (`once on timeout with limit 50`). | **Within frozen contract** (aligns `TOTAL_CHANGED` with every other `gate = 3` failure's `fallbackHits` behavior; confirm with PO after telemetry verifies `TOTAL_CHANGED`). |
| **Option B — Restart layer from `offset=0` on `DUPLICATE_RULE_UID` and reset `restarts` on `fallbackHits`** | `DUPLICATE_RULE_UID` (Rank 2) | Treat cross-page `DUPLICATE_RULE_UID` as a concurrent-change layer restart (sharing the bounded `MAX_LAYER_RESTARTS = 2` budget, matching `ListingRejected.CONCURRENT` on object listings) instead of a futile same-offset retry, and reset `restarts = 0` when `fallbackHits` transitions from `gate = 3` to `gate = 1`. | **None.** Bounded layer restart already exists for `TOTAL_CHANGED`; no new command or gate retry change. | **Within frozen contract** if telemetry shows `DUPLICATE_RULE_UID`. |
| **Option C — Preserve `API_RESPONSE_ERROR` as terminal code when `API_ERROR` exhausts access retry/fallback** | `API_ERROR` (Rank 3) | Keep the existing access retry + `fallbackHits` behavior when `check=API_ERROR`, but if the final `gate = 1` retry also fails with `check=API_ERROR`, surface `: API_RESPONSE_ERROR` (matching NAT and object reads) so operators see "vendor API error" rather than "invalid or incomplete reply". | **None.** Zero transport or retry change; presentation/classification accuracy only. | **Within frozen contract** if telemetry shows `API_ERROR`. |
| **Option D — Tolerate short intermediate pages in `CpPolicyParallelCollection` (or proven empty-section vendor shape)** | `PAGE_END` (Rank 4) or `NESTED_RULE_COUNT` (Rank 5) | For `PAGE_END`: when `to < end` on slice `[offset, end)`, either trim rules past `end` on the `limit 100` gap read (deduplicating against `[end, end+100)`) or wait to advance sequentially from `to` without enforcing `to <= end`, keeping `limit 100` unchanged. For `NESTED_RULE_COUNT`: adjust `ruleCount` **only if** live telemetry + vendor documentation/evidence prove an empty-section counter discrepancy. | **None** (keeps `limit 100` verbatim; never changes command text). | **Within frozen contract** once proven by persisted telemetry. |
| **Option E — Gate / Command / Retry Extensions (Not Recommended Before Telemetry)** | Persistent `TIMEOUT` / `API_ERROR` / cross-page publish races | E1: Extend `retry_rule` on `cp_policy_access_rulebase_uid` / `cp_policy_access_rulebase_uid_hits` or lower `limit` on `show-hits true`.<br>E2: Pin one read-only published MDS session per domain (`mgmt_cli login -d <DOMAIN> enter-last-published-session true` + `-s <session-file>`) instead of stateless `-r true` per page.<br>E3: Restrict `show-hits true` to the daily `00:00` full-refresh window (`Mode.FULL`) so daytime `CHANGED_ONLY` runs (`06:00/12:00/18:00`) use `gate = 1` even on changed/non-trial domains. | **E1 & E2 require capability-gate + allowlist amendments** (new command flags/session lifecycle or modified `retry_rule`). **E3** changes hit-count refresh cadence on non-reused daytime runs (product policy choice, no gate row edit). | **Explicit PO decision required** (and network-device command gate sign-off for E1/E2). |

### Recommended Immediate Sequence

1. **Deploy this telemetry-only commit** (zero command, retry, frequency, or schema change).
2. **On the next `PARTIAL_SNAPSHOT` (or via the SQL query in §3.3 even on a recovered run)**, read `POLICY_CP_REJECT_<CHECK>_EXIT_<EXIT>_EOF_<EOF>_SIZE_<BUCKET>_COUNT_<N>` and `jobs.terminal_reason`.
3. **If `TOTAL_CHANGED` is confirmed** (expected for `show-hits true` failures): implement **Option A1 + Option A2** (and ask PO whether daytime `Mode.CHANGED_ONLY` windows should also skip `show-hits true` per **E3**, since `PolicyCollectionJobExecutor.java:46-47` already states *"hit counts refreshed once a day"* in the `00:00` window).

---

## 6. PO decision 2026-12-17

Product Owner poll decision on `2026-12-17`:

- **Options A1 + A2**: *"İkisini de şimdi yap"* — approved for immediate implementation.
- **Option E3**: *"Evet, yalnızca gece oku"* — approved: Check Point rule hit counts (`show-hits true`, `gate = 3`) run only in the nightly `00:00 Europe/Istanbul` `Mode.FULL` refresh (and explicit `Mode.FULL` full refreshes).

Applied scope (zero device-command text, page-limit, retry-rule, timeout, frequency, or `gate_registry` row changes):

1. **A1 (`CpPolicyParallelCollection`)**: When `offset=0` of an access or NAT layer completes (or an active layer restarts on `TOTAL_CHANGED` or falls back via `fallbackHits`), its remaining/restarted pages are enqueued at the **front** of `pending` in ascending offset order (depth-first per active layer across the configured sessions, `maxSessions` unchanged).
2. **A2 (`CheckPointPolicyCollector.access` and `CpPolicyParallelCollection.restartOrFail`)**: When `gate = 3` (`show-hits true`) exhausts `MAX_LAYER_RESTARTS` (`2`, i.e. 3 passes) on `TOTAL_CHANGED`, the collector invokes `fallbackHits` to `gate = 1` (without `show-hits true`) with `restarts` reset to `0` instead of failing the policy unit. The `gate = 1` pass retains its own `MAX_LAYER_RESTARTS` budget, and hit metrics on that fallen-back layer stay missing (`null`) for that `Mode.FULL` run just like every other `fallbackHits` transition.
3. **E3 (`CheckPointPolicyCollector`, `CpPolicyParallelCollection`, `CpDomainReuse`)**: `show-hits true` (`gate = 3`) is enabled only when `request.mode() == Mode.FULL`. Daytime `Mode.CHANGED_ONLY` runs (`06:00 / 12:00 / 18:00 Europe/Istanbul`, plus unscheduled automatic and manual `CHANGED_ONLY` runs) always use `gate = 1` even on changed or non-trial domains; matching access rules carry forward their last collected `HitCounts` with the original `collectedAt` timestamp unchanged (newly added rules stay `null` until the next `Mode.FULL` run) so UI hit-count staleness and `hits_collected_at` remain truthful.
