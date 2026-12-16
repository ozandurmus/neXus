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
