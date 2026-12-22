# PO decision record - 2026-12-16: Palo Alto config-log backfill and Check Point counter retention measurement

**Status: RATIFIED - PO DECISION (poll answers, 2026-12-16).** Recorded by the engineering lane from the Product Owner's
answers, quoted verbatim with an English rendering. It decides two questions. It does not freeze any contract by itself:
the gate amendment it approves (section 3) is applied to the registry only when its own build says so (section 4).

## 1. The Product Owner's answers (verbatim, with English rendering)

| # | Question (as asked) | Answer | English rendering |
|---|---|---|---|
| A | "Palo Alto eski değişikliklerinin yöneticisini bulmak için Panorama değişiklik kaydı tek seferlik geriye dönük okunsun mu? ... en fazla 40 sayfa (40.000 kayıt) ... onaylı normal sınır 4 sayfa. Yalnızca deneme Panorama'sında, bir kez ve security_admin başlatarak çalışır." | "Onaylıyorum" | Should the Panorama change log be read once, backwards, to find the administrator of older Palo Alto changes? ... at most 40 pages (40,000 entries) ... the approved normal limit is 4 pages. It runs only on the trial Panorama, once, and only when a security_admin starts it. - "I approve." |
| B | "Check Point yönetim sunucusundaki sayaç saklama süresi ölçülsün mü? Komut `mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties` ... tek bir domain'de bir kez" | "Onaylıyorum" | Should the counter retention period on the Check Point management server be measured? Command `mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties` ... once, on one domain. - "I approve." |

## 2. Decisions

| # | Decision |
|---|---|
| D1 | **Palo Alto one-time config-log backfill is approved.** One read of the Panorama configuration log of the one trial Panorama (`UI2_POLICY_PAN_CONFIG_LOG_TRIAL_SOURCE`), at most 40 pages of 1000 entries (40,000 entries) in one job. It is started once, by a `security_admin`, through the policy collection endpoint with `mode` `CONFIG_LOG_BACKFILL`. It is never scheduled, never automatic and never queued by a discovery. |
| D2 | The existing Panorama config-log literals are unchanged: `pan_policy_config_log_enqueue` (P-2) and `pan_policy_log_job_get` (P-4). The normal read keeps its limit of 4 pages per job window. The backfill is the only read above that limit, and only for D1. |
| D3 | The gate amendment of `PAN_CHANGE_ACTOR_FROM_PANORAMA_CONFIG_LOG_2026_11_11.md` section 14 is **APPROVED** as written: once per source, ever; at most 40 pages of `nlogs=1000`; `<ts>` is the device-local time of the first unresolved history row minus 30 days (not the stored cursor); P-4 every 2 s, at most 30 polls per page; no retry; 30 s timeout. Fields 1-5 and 7-10 are unchanged. |
| D4 | The trial setting `UI2_POLICY_PAN_CONFIG_LOG_BACKFILL_APPROVED` is set to `true` in the policy deployment manifest (`deploy/ui2/57-policy-deployment.yaml`). Any other value stays off (fail closed). |
| D5 | **Check Point counter retention is approved to be measured, once.** Command: `mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties`, run once against one Check Point domain. The measurement reads the management server's global counter-retention property. What it records is fixed by the gate entry of D6, not by this record. A separate lane implements the measurement. |
| D6 | D5 approves the measurement only. The command needs its own network-device command gate entry (vendor, class, shell/context, timeout, retry, frequency, session reuse, unsupported behaviour, secret-output risk, safe telemetry) before any lane runs or ships it. This record adds no gate row. |
| D7 | **Amendment (PO 2026-12-16, same day): no UI button.** A one-time read gets no permanent control, so the Policy screen button and dialog are removed; the single run is started by the orchestrator through the worker's own enqueue path under a one-time PO authorization, replacing the endpoint start of D1. The server mode `CONFIG_LOG_BACKFILL`, its `security_admin`-only refusal, the once-per-source rule and the D4 switch stay; migration V399 widens the `policy_collection_request_mode_check` CHECK so the mode can be stored. |

## 3. Gate amendment approved (P-2 and P-4)

The amendment table of design section 14 is approved as the text of field 6 for `pan_policy_config_log_enqueue` and
`pan_policy_log_job_get`: "once per source, ever, started by a `security_admin` (not automatic); at most 40 pages of
`nlogs=1000` in that job; `<ts>` matches the existing timestamp shape and is the device-local time of the first unresolved
history row minus 30 days; P-4 every 2 s, at most 30 polls per page".

## 4. What this record does not decide, and the open contradiction

- **The registry text is not yet amended.** `ui2/capability-registry/src/main/resources/capabilities/gate_registry_fixture.yaml`
  and the V163 seed (rows `pan_policy_config_log_enqueue` and `pan_policy_log_job_get`) still state "at most 4 pages per
  Panorama per job window" and "<ts> stored cursor". The approved amendment (section 3) contradicts that text. Per the
  constitution, this disagreement is reported, not silently reconciled. Applying it needs a reserved migration number and a
  fixture change, which the lane that carried the backfill code did not make. **The PO or a later lane must decide how and
  when the registry text changes.** Until then the registry describes the older, narrower read.
- The runtime backfill bound (40 pages, `BACKFILL_MAX_PAGES`) is set in code and is not read from the registry row.
- Retention of the stored administrator names is unchanged by this record (PO D5 of 2026-11-12).
- The Check Point measurement, its gate entry, and any change to counter-retention handling are separate work.

## 5. Evidence and scope

- Synthetic data only in this record and in its tests; no device, host or customer identity is recorded here.
- The one-time read runs only on the trial Panorama. The backfill refuses any other source before a device call.
- The administrator names it finds are stored under the existing rules (`PAN_CHANGE_ACTOR_FROM_PANORAMA_CONFIG_LOG_2026_11_11.md`
  section 6 and PO 2026-11-12 D2/D5). The record does not widen them.

## Addendum 2026-12-18: masked failure shape and one more Check Point attempt

**Status: RATIFIED - PO DECISION (chat, 2026-12-18).** Recorded by the engineering lane. It amends D5 ("once") only.

**Background.** The one D5 measurement ran on 2026-12-17 and completed with the stored projection
`{"status":"UNKNOWN","outcome":"VENDOR_ERROR","elapsedMs":168,"sizeBucket":"<4KiB"}`. The management server refused the
command, and the projection did not record why.

**The Product Owner's words (verbatim, with English rendering).**

| Words | English rendering |
|---|---|
| "ölçüm cihazda hata vermesin. Komutu tek seferlik sen terminalinde maskeli çalıştır bu şekilde parsingi yapar ona göre kod yazarsın." | "The measurement must not error on the device. Run the command one more time, masked, so that you see the parsing and write the code to it." |

**Decisions.**

| # | Decision |
|---|---|
| A1 | **One more attempt.** "Once, ever" becomes "at most two attempts in total; the second runs only when the first recorded a non-OK outcome". An OK first attempt, a first attempt whose stored outcome cannot be read, or two recorded attempts refuse the job before any session opens (`CP_RETENTION_MEASUREMENT_ALREADY_RECORDED` / `CP_RETENTION_MEASUREMENT_ATTEMPTS_USED`). |
| A2 | **Same path.** The second attempt is the same job on the product path, with the same literal `mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties`, the same MEASUREMENT_ONLY gate row, the same SSH transport and management credential, and the same 30 s timeout. There is no retry inside the job. "Masked, in the terminal" means the masked projection is read through `GET /api/v2/diagnostics/system-log-measurements?vendor=check_point`. HOST-A is never a jump host, and no manual device session is opened (AGENTS.md diagnostic-path law). |
| A3 | **Masked failure shape.** Every non-OK outcome also stores `failureShape`, which holds:<br>- `answerForm`: `EMPTY` / `JSON_OBJECT` / `JSON_ARRAY` / `JSON_SCALAR` / `TEXT_THEN_JSON_OBJECT` / `JSON_OBJECT_THEN_TEXT` / `NOT_JSON` / `NOT_READ`<br>- `exitStatusClass` and `lineCountBucket`<br>- the sorted safe top-level key names, and a count of the names withheld<br>- the vendor error `code`, kept only when it matches `[a-z0-9_]{1,64}` (otherwise `OTHER`, and `MISSING` when absent)<br>- for `message`, and for any non-JSON text, only a closed class (`DOMAIN`, `LOGIN`, `PERMISSION`, `SYNTAX`, `LOCKED`, `NOT_FOUND`, `TIMEOUT`, `OTHER`) and a length bucket<br>- for the `errors` / `warnings` / `blocking-errors` lists, a count and the same code/class for at most four entries.<br>A reply with a `hit-count` object also stores `hitCountTree`: key-name paths and value types only. Besides the two retention tokens and the code token, no value is ever kept. |
| A4 | **Domain form.** The setting `UI2_CP_RETENTION_MEASURE_DOMAIN_ID` keeps its safe pattern `[0-9A-Za-z-]{8,64}` and is placed into the command exactly as written. The `mgmt_cli` help text describes `-d` as taking the "Name, uid or IP-address" of the domain, so it does not show that the uid form is refused. Why the first attempt was refused is **UNKNOWN** until the failure shape of A3 is read. The repository's policy and discovery reads pass the domain name (from `show-domains`), and a name made only of letters, digits and hyphens, 8-64 characters long, already fits the pattern. Choosing which form to configure is an operator setting, not a code change. |

**Not changed.** The command, its gate row and its frequency are unchanged, and there is no UI. The gate row's
`safe_telemetry_fields` text (V404 and the fixture) still lists the 2026-12-16 fields only. The added `failureShape` and
`hitCountTree` fields are authorized by this addendum. Aligning the registry text needs a reserved migration and a
fixture change, which this lane does not make; this is reported, not silently reconciled.

## Addendum 2026-12-18 (third attempt)

**Status: RATIFIED - PO DECISION (poll answer, 2026-12-18).** Recorded by the engineering lane. It amends D5 and A1 only.

**Why (root cause fixed).** Attempt 2 on 2026-12-18 completed in `159 ms` with
`{"status":"UNKNOWN","outcome":"VENDOR_ERROR","elapsedMs":159,"sizeBucket":"<4KiB","failureShape":{"answerForm":"EMPTY","exitStatusClass":"ZERO","lineCountBucket":"0"}}`.
Root-cause analysis (`docs/design/ROOT_CAUSE_CP_RETENTION_EMPTY_ANSWER_2026_12_18.md`) established that
`CpHitCountRetentionMeasurementJobExecutor` had issued unprefixed `mgmt_cli` over a bare non-PTY `ChannelExec`
(`DeviceTransport.exec`) lacking the Check Point interactive Expert login environment and discarding `stderr` (giving immediate
`exit 0` with empty `stdout`), whereas every working Check Point `mgmt_cli` read runs over the persistent interactive Expert
PTY shell. The in-contract transport fix (`DeviceTransport.execInteractiveStreaming` inside
`JobTranscriptScope.withoutRecording` with the `16 MiB` `LineSink` bound, matching `CheckPointPolicyCollector`) shipped in
`D20261218-09`.

**The Product Owner's answer (verbatim, with English rendering).**

| Question (as asked) | Answer | English rendering |
|---|---|---|
| "Check Point ölçümünü üçüncü ve son kez göndereyim mi?" | "Evet, gönder" | "Shall I send the Check Point measurement a third and last time?" - "Yes, send it." |

**Decisions.**

| # | Decision |
|---|---|
| B1 | **Third and last attempt (cap 3).** `CpHitCountRetentionMeasurement.MAX_ATTEMPTS` is raised from `2` to `3` (amending D5 and A1): at most three attempts in total, ever; a further attempt runs only when every recorded prior attempt stored a readable non-`OK` outcome. Any recorded `OK` outcome, any unreadable stored outcome (fail closed), or three recorded attempts refuse the job before any SSH session opens (`CP_RETENTION_MEASUREMENT_ALREADY_RECORDED` / `CP_RETENTION_MEASUREMENT_ATTEMPTS_USED`). |
| B2 | **Same command literal and gate, one execution.** Attempt 3 executes the exact same command literal `mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties` under the same `MEASUREMENT_ONLY` `CLASS_0_READ` gate row (`cp_policy_global_properties_hit_count`, V404 and `gate_registry_fixture.yaml`), with the same `30 s` timeout, `retry = none`, `cp_multi_domain_server` `expert` context, and masked projection (`CpHitCountRetentionProjection`), over the `D20261218-09` interactive Expert PTY shell path. It runs as one execution only (one job, one SSH session, one command, no retry). |
| B3 | **Domain setting and immediate removal.** For the one execution, the operator sets `UI2_CP_RETENTION_MEASURE_DOMAIN_ID` (matching the domain `name` form passed to `-d` by `CheckPointPolicyCollector`; see `docs/design/ROOT_CAUSE_CP_RETENTION_EMPTY_ANSWER_2026_12_18.md` section 5) and removes `UI2_CP_RETENTION_MEASURE_DOMAIN_ID` (resetting it to empty) right after the measurement records, returning the worker immediately to its fail-closed default (`CP_RETENTION_MEASUREMENT_NOT_ALLOWED`). |

**Not changed.** No device command literal, capability gate row, timeout, retry rule, migration, or UI changes.

## Addendum 2026-12-22 (fourth attempt)

**Status: RATIFIED - PO DECISION (poll answer, 2026-12-22).** Recorded by the engineering lane. It amends D5, A1, A4 and B1 only.

**Why.** Attempt 3 stored `UNKNOWN` / `VENDOR_ERROR` with `answerForm = NOT_JSON`, `textClass = LOGIN`, exit status class `ZERO`,
`1080 ms`. It was armed with `CpChangedOnlyDomains.TRIAL_DOMAIN`. That value is Overwatch's own internal domain reference
(`policy_collection_domain.domain_ref`), not a vendor uid and not a domain name, so the management server could not have known
it. Section 5 of `docs/design/ROOT_CAUSE_CP_RETENTION_EMPTY_ANSWER_2026_12_18.md` had already required the domain **name**; the
operator missed it.

**The Product Owner's answer (verbatim, with English rendering).**

| Question (as asked) | Answer | English rendering |
|---|---|---|
| "Saklama süresini nasıl öğrenelim: SmartConsole'dan bakarım / Dördüncü deneme" | "Dördüncü deneme" | "How shall we learn the retention period: I look it up in SmartConsole / A fourth attempt" - "A fourth attempt." |

**Decisions.**

| # | Decision |
|---|---|
| C1 | **One more attempt (cap 4).** `CpHitCountRetentionMeasurement.MAX_ATTEMPTS` is raised from `3` to `4`. Every other guard stays: a further attempt runs only when every recorded prior attempt stored a readable non-`OK` outcome; a fifth attempt is refused before any SSH session opens. |
| C2 | **Same command literal and gate, one execution.** `mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties`, the same `MEASUREMENT_ONLY` gate row, the same 30 s timeout and transport. One job, one session, one command, no retry. |
| C3 | **Domain name only.** A UUID-shaped `UI2_CP_RETENTION_MEASURE_DOMAIN_ID` value counts as invalid: nothing runs and no SSH session opens (`CP_RETENTION_MEASUREMENT_SETTING_INVALID`). This also refuses the vendor uid form. The accepted pattern is otherwise unchanged. No real domain name is written into the repository. |
| C4 | **Immediate removal.** The setting is removed right after the measurement records. |

**Not changed.** No device command literal, capability gate row, timeout, retry rule, migration or UI change. The gate row's
`max_frequency` text still says "exactly one" measurement; the attempt cap is authorized by these addenda, and aligning the
registry text needs a reserved migration and a fixture change that this lane does not make.
