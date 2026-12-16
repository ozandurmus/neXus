# Check Point hit-count retention read (`show-global-properties`) — network-device command gate proposal

## Status

**DRAFT -- DO NOT FREEZE. Every row: PROPOSED -- awaiting PO approval (2026-12-16).** This document is the network-device command gate *proposal* (`AGENTS.md` "Network action taxonomy" and "Check Point"; `docs/AI_DEVELOPMENT_PROTOCOL.md` "Network-device command gate"; shape of `docs/design/CP_INVENTORY_COMMAND_GATE_ENTRIES.md`) requested by Product Owner decision **D1** of `docs/design/PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md` (`RATIFIED`).

**This document approves no command, adds no `gate_registry` row or migration, changes no `*Allowlist.java` or `CpPolicyGates` / `MgmtCliCommands` class, and contacts no device or host.**

**Approval and first-run path (`AGENTS.md` PO Amendment 2026-09-26, ad hoc parser diagnostics):**
1. A subsequent implementation/measurement lane (`policy_insights_p3__cp_retention_read_measurement`, waiting on PO gate approval) prepares the bounded parser and diagnostic projection and presents the **exact code, exact command literal, explicit target scope (one PO-named domain on one enrolled Check Point management server), and sanitized output projection (§3)** to the Product Owner.
2. Only after explicit Product Owner approval of that literal and target may **one read-only measurement run** execute through Overwatch's existing controlled policy-collection SSH transport (`AGENTS.md` "Diagnostic-path law"; HOST-A is never a jump host). *"Approval of one command does not approve the next."*
3. Only after the sanitized measurement record is committed and reviewed may a separate PO-approved migration transition the gate row to `SIGNED_OFF` for routine policy collection.
4. **Interim product behaviour until approved, measured, signed off, and collected (`PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md` D1 & §1.2):** The Check Point Unused (`I10`) presentation states plainly: *"Management hit-count retention is not known (Check Point default is 3 months); hits older than the management retention period are not reported by the manager."*

## 1. Vendor documentation basis and parser-boundary scope restriction

Official Check Point sources verified in `docs/design/POLICY_INSIGHTS_S7_CP_HITCOUNT_VENDOR_RESEARCH_2026_12_16.md` (§1 `API` v1.5–v2.2.1, `SM8120` pp. 347–349):

- **Management API command:** `show-global-properties` (available from Check Point R81.20 / Management API v1.8; returns `GlobalPropertiesReply`).
- **Why scope restriction is enforced in memory rather than via a CLI flag:** In the official Check Point Management API specification, `show-global-properties` accepts no section-filter or field-projection argument (unlike rulebase reads, it returns the domain/management `GlobalPropertiesReply` object as a whole). Limiting the read strictly to the **`hit-count`** section is therefore enforced at the in-memory parser boundary (`AGENTS.md` "Raw-evidence law"):
  - **Retained fields (the entire parse scope — two fields under root key `hit-count`):**
    1. `hit-count.enable-hit-count` — boolean (`true` / `false`; documented default `true`, research finding 4.3 `HIGH`). Missing or non-boolean value -> `UNKNOWN` (`null`).
    2. `hit-count.keep-hit-count-data-up-to` — string mapped strictly against the vendor's closed documented enum (`HitCountGlobalPropertiesRequest.keep-hit-count-data-up-to` valid values: `"3 months"`, `"6 months"`, `"1 year"`, `"2 years"`, documented default `"3 Months"` / `"3 months"`, research finding 3.1 `HIGH`). Case-insensitive exact match on those four literals maps to closed tokens `THREE_MONTHS` (90 nominal days), `SIX_MONTHS` (180 nominal days), `ONE_YEAR` (365 nominal days), `TWO_YEARS` (730 nominal days); any missing or other value (including database anomaly values implicated in Check Point `sk182695`) maps fail-closed to `UNKNOWN`, never cast or guessed (`AGENTS.md` "UNKNOWN / fail-closed law").
  - **Discarded fields:** Every other top-level and nested member of `GlobalPropertiesReply` (`firewall`, `nat`, `remote-access`, `user-accounts`, `identity-awareness`, `stateful-inspection`, `advanced-conf`, `uid`, `name`, `domain`, `meta-info`, etc.) is **discarded in memory immediately upon JSON parse** and never persisted, logged, recorded in job transcripts (`JobTranscriptScope.withoutRecording`), or exposed on any API route.
- **Multi-Domain (`-d '<DOMAIN>'`) note for the single measurement (`UNKNOWN` until measured):** Every existing `CpPolicyGates` command on `cp_multi_domain_server` runs scoped to `-d '<DOMAIN>'` (`MgmtCliCommands.quote(domain)`, e.g., `mgmt_cli -r true -d '<DOMAIN>' -f json show-last-published-session`). Research findings 3.4 and 4.6 establish per-domain retention behaviour on Multi-Domain Security Management (`MEDIUM`), while whether `-d '<DOMAIN>'` returns `hit-count` directly or inherits from the Global/MDS context at default `details-level` is `UNVERIFIED` until the one PO-approved measurement run checks field presence. Any change to the literal string (for example adding `details-level full` or omitting `-d '<DOMAIN>'`) would be a different canonical command key and is **not** covered without its own gate entry and PO approval.

## 2. Gate entry (ten items, shape of `CP_INVENTORY_COMMAND_GATE_ENTRIES.md`)

Ten items in the gate's order (`docs/AI_DEVELOPMENT_PROTOCOL.md` "Network-device command gate"):
1 why required; 2 class; 3 vendor / platform / shell / context; 4 timeout; 5 retry; 6 maximum frequency per endpoint; 7 session reuse; 8 unsupported behaviour; 9 secret-bearing output risk; 10 safe telemetry — plus parse scope and gate status.

| # | Proposed read (canonical literal) | 1. Why required | 2. Class | 3. Vendor / platform / shell / context | 4. Timeout | 5. Retry | 6. Maximum frequency per endpoint | 7. Session reuse | 8. Unsupported behaviour | 9. Secret-bearing output risk | 10. Safe telemetry | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties` | PO decision D1 (`PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md`): read Check Point management hit-count enablement and retention period so Policy Insights `I10` (Unused) compares `thresholdDays` (180 d default) against actual management hit-count retention instead of treating hits aged out of a shorter retention (3-month default) as 180-day unused | `CLASS_0_READ` | Check Point Multi-Domain Security Management, `cp_multi_domain_server`, Expert landing shell (`expert`), `SSH_EXEC` (`<DOMAIN>` single-quoted via `MgmtCliCommands.quote`, non-blank, no ISO control chars, identical to `show-last-published-session`) | 30 s | none | **First real run:** exactly **one** PO-approved diagnostic measurement on one PO-named domain (`AGENTS.md` PO Amendment 2026-09-26). **After `SIGNED_OFF`:** at most once per collected domain per policy collection run (manual policy request; automatic scheduled run at most once per domain per 6 hours; skipped on `CHANGED_ONLY` domain reuse when the domain is not re-read) | Reuses the existing authenticated policy-collection SSH session (`CheckPointPolicyCollector` / `CpPolicyParallelCollection`), issued serially inside that session; opens no extra SSH session, no HTTPS/443 path, and no new credential boundary | Pre-R81.20 / API < v1.8 unknown command, read-profile authorization refusal, non-JSON output, vendor `TimeRange` exception (`sk182695`), missing `hit-count` object, or unrecognised `keep-hit-count-data-up-to` value -> fail closed to `UNKNOWN` (`hitCountEnabled = null`, `hitCountRetention = UNKNOWN`) and **retain the policy snapshot without failing policy collection** | `GlobalPropertiesReply` includes other management-wide sections (`user-accounts`, `remote-access`, `identity-awareness`, `firewall`, `advanced-conf`) whose live field inventory is `UNVERIFIED` until measured. Mitigated by: (a) running inside `JobTranscriptScope.withoutRecording`; (b) extracting only `hit-count.enable-hit-count` (boolean) and `hit-count.keep-hit-count-data-up-to` (4-value closed enum) in memory and discarding all other JSON nodes immediately; (c) sensitive-key-name check in the one measurement (§3) before `SIGNED_OFF` | `["outcome", "hitCountEnabled", "retentionBucket"]` — closed outcome token, boolean/null, and closed retention enum token (`THREE_MONTHS`, `SIX_MONTHS`, `ONE_YEAR`, `TWO_YEARS`, `UNKNOWN`) + elapsed ms; no raw JSON, no domain/server names, no other global properties persisted or logged | **PROPOSED -- awaiting PO approval** |

### Companion `gate_registry` column mapping (for a future PO-approved migration only — NOT inserted here)

Matches the schema of `V121__policy_hit_counts.sql` and `V130__cp_policy_access_layer_uid.sql`:

| `gate_registry` column | Proposed value |
| --- | --- |
| `gate_id` | `cp_policy_global_properties_hit_count` |
| `vendor` | `check_point` |
| `platform_role_scope` | `cp_multi_domain_server` |
| `shell_context` | `expert` |
| `transport_kind` | `SSH_EXEC` |
| `canonical_command_key` | `mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties` |
| `action_class` | `read` (`ActionClass.CLASS_0_READ`) |
| `sign_off_state` | `PROPOSED` in this document (never inserted without a migration; `DRAFTED` never authorizes transport per `PolicyHitGates`; `SIGNED_OFF` only after the PO approves the measurement and then signs off live collection) |
| `timeout_s` | `30` |
| `retry_rule` | `none` |
| `max_frequency` | `one PO-approved diagnostic measurement first; after sign-off: manual policy request; automatic at most once per domain per 6 hours` |
| `session_reuse_rule` | `existing policy SSH session; serial` |
| `unsupported_behavior_ref` | `UNKNOWN; retain policy snapshot without hit-count retention setting` |
| `secret_output_risk` | `global properties object; withoutRecording; parse only hit-count.enable-hit-count and hit-count.keep-hit-count-data-up-to in memory; discard raw response` |
| `safe_telemetry_fields` | `["outcome", "hitCountEnabled", "retentionBucket"]` |
| `source_document_pointer` | `docs/design/CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md; PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md D1` |

*Platform-scope note:* If a standalone single-domain Check Point Security Management Server (`cp_security_management`, without `-d '<DOMAIN>'`) is ever enrolled for policy collection, that command form (`mgmt_cli -r true -f json show-global-properties`) has a distinct `platform_role_scope` and `canonical_command_key` and requires its own gate row and PO approval.

## 3. First real run: one PO-approved measurement and sanitized output projection

Per `AGENTS.md` PO Amendment 2026-09-26 (*"A one-off or incremental device command sent through Overwatch to measure output for a parser requires the Product Owner to review the exact code, command, target scope, and sanitized output projection and approve that command before execution"*):

1. **Preconditions before the measurement executes:**
   - The measurement lane (`policy_insights_p3__cp_retention_read_measurement`) commits the bounded parser and unit tests (including a test proving that planted sensitive strings in sibling `GlobalPropertiesReply` sections such as `user-accounts`, `remote-access`, `firewall`, and `advanced-conf` never survive in the parsed record, logs, exceptions, or `JobTranscriptScope`).
   - The Product Owner reviews the exact parser/caller code, the exact literal `mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties`, the single target domain scope, and the projection below, and explicitly approves **one** execution.
2. **Sanitized output projection (the ONLY data the measurement may emit or record):**
   - `outcome`: one of `OK`, `MISSING_HIT_COUNT_SECTION`, `UNRECOGNISED_RETENTION_ENUM`, `UNSUPPORTED_COMMAND`, `REFUSED`, `VENDOR_ERROR`, `TIMEOUT`, `TRANSPORT_ERROR`;
   - `elapsedMs` and response byte-size bucket (`< 4 KiB`, `< 64 KiB`, `< 256 KiB`, `>= 256 KiB`);
   - `hasHitCountObject`: boolean (`true` / `false`);
   - `hitCountFieldNames`: sorted list of key names inside `hit-count` only (expected: `["enable-hit-count", "keep-hit-count-data-up-to"]`) — field names only, no unrecognised raw values;
   - `enableHitCount`: `TRUE` / `FALSE` / `MISSING` / `NON_BOOLEAN`;
   - `retentionBucket`: `THREE_MONTHS` / `SIX_MONTHS` / `ONE_YEAR` / `TWO_YEARS` / `MISSING` / `UNRECOGNISED` (closed token only; if `UNRECOGNISED`, report string length and character-class shape only, never the raw string);
   - `topLevelKeyCount`: integer count of top-level keys discarded in memory;
   - `sensitiveKeyNamePresentOutsideHitCount`: boolean whether any key name anywhere outside `hit-count` matches `(?i)(pass|secret|key|token|auth|cred|community|hash|cert|private)` — boolean only, never field values.
3. **Never emitted, stored, or logged:** raw JSON, domain names, management hostnames or IPs (any reference uses `aiview` pseudonyms such as `FW-TANGO-04`), object UIDs, administrator names, or any value outside the two `hit-count` fields above.

## 4. Product behaviour before and after gate approval

| Stage | Gate state | Check Point `I10` / Unused presentation |
| --- | --- | --- |
| **Now (until PO approves measurement, measurement runs, and `SIGNED_OFF` ships)** | `PROPOSED -- awaiting PO approval` (not in `gate_registry`, never executed) | Shows the D2 silent-zero caveat and the D1 interim notice: *"Management hit-count retention is not known (Check Point default is 3 months); hits older than the management retention period are not reported by the manager."* (`PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md` §1.2) |
| **Measurement run** | One-off PO-approved diagnostic run on one domain (`AGENTS.md` PO Amendment 2026-09-26) | Unchanged in production UI; produces only the sanitized measurement record of §3 |
| **Live collection (separate post-measurement lane + PO sign-off migration)** | `SIGNED_OFF` in `gate_registry` | Stores `{hitCountEnabled, hitCountRetentionBucket}` in parsed snapshot metadata; shows measured retention (`3 months` / `6 months` / `1 year` / `2 years`, or `Global Hit Count is disabled`, or `not known` on read failure/`UNKNOWN`) and warns (never refuses) whenever `thresholdDays` exceeds the measured retention period |

## Cross-references

- `docs/design/PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md` (`RATIFIED`) — D1, D2, §1.1, §1.2.
- `docs/design/POLICY_INSIGHTS_S7_CP_HITCOUNT_VENDOR_RESEARCH_2026_12_16.md` (`RESEARCH RECORD`) — findings 1.2, 3.1, 3.2, 3.4, 4.3, 5.4, §4.4 item 2.
- `docs/design/CP_INVENTORY_COMMAND_GATE_ENTRIES.md` — ten-column gate table shape.
- `ui2/job-engine/src/main/java/com/securityexpert/nexus/ui2/jobs/policy/CpPolicyGates.java` and `ui2/worker-core/src/main/java/com/securityexpert/nexus/ui2/worker/discovery/cp/MgmtCliCommands.java` — existing `cp_multi_domain_server` `mgmt_cli` gate and quoting discipline.
- `AGENTS.md` — "Network action taxonomy", PO Amendment 2026-09-26, "Diagnostic-path law", "Raw-evidence law", "UNKNOWN / fail-closed law".
