# Policy Insights S7 prerequisite: Check Point rule hit-count aggregation, official vendor documentation research

**Status: RESEARCH RECORD (2026-12-16). Not a contract, not a decision, not implementation authority.** It answers the
S7 prerequisite of `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` (FROZEN) row S7 ("official vendor documentation
research for Check Point cluster aggregation; no new device command") and feeds sections 3 and 9 of
`POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md` (DRAFT -- DO NOT FREEZE). Motivation:
`POLICY_INSIGHTS_S2_REAL_ENV_RESULT_2026_12_15.md` (38 Check Point rules with no Overwatch hit in 90 days but a Tufin
hit). Backlog: `policy_insights_p3_counter_samples_contract_review`.

No device command was run, no device or host was reached, and no code changed. Sources are official Check Point
publications only (administration guides, the Management API reference and its published data files, Jumbo Hotfix
Accumulator release notes, publicly readable sk text). Community forum posts were not used as evidence; where only
such posts address a question, the question is graded UNKNOWN. Nothing below is filled from general product
knowledge (AGENTS.md "Vendor semantics law"). No real hostname, address, serial, user or rule name appears here;
vendor example object names are replaced by `<GATEWAY>`.

## 1. Sources read

| Id | Source | URL | Section read |
|---|---|---|---|
| SM81 | R81 Security Management Administration Guide | https://sc1.checkpoint.com/documents/R81/WebAdminGuides/EN/CP_R81_SecurityManagement_AdminGuide/Topics-SECMG/Analyzing-the-Rule-Base-Hit-Count.htm | "Analyzing the Rule Base Hit Count" (subsections "Enabling or Disabling Hit Count", "Hit Count Display") |
| SM8120 | R81.20 Security Management Administration Guide (HTML; PDF edition dated 08 December 2026, pages 347-349) | https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_SecurityManagement_AdminGuide/Content/Topics-SECMG/Analyzing-the-Rule-Base-Hit-Count.htm and https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_SecurityManagement_AdminGuide/CP_R81.20_Quantum_SecurityManagement_AdminGuide.pdf | Same section; text identical to SM81 |
| SM82 | R82 Security Management Administration Guide | https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SecurityManagement_AdminGuide/Content/Topics-SECMG/Analyzing-the-Rule-Base-Hit-Count.htm | Same section; text identical to SM81 |
| TP8210 | R82.10 Threat Prevention Administration Guide | https://sc1.checkpoint.com/documents/R82.10/WebAdminGuides/EN/CP_R82.10_ThreatPrevention_AdminGuide/Content/Topics-SECMG/Analyzing-the-Rule-Base-Hit-Count.htm | Same section, reworded; adds NAT and HTTPS Inspection support notes |
| OLH8120 | R81.20 SmartConsole Help (PDF, pages 106-107) | https://sc1.checkpoint.com/documents/R81.20/SmartConsole_OLH/EN/CP_R81.20_SmartConsole_OLH.pdf | "Analyzing the Rule Base Hit Count" |
| API | Check Point Management API Reference, versions v1.5 to v2.2.1 (default v2.2.1). The reference page renders from published JSON data files, which were read directly | Page: https://sc1.checkpoint.com/documents/latest/APIs/index.html#cli/show-access-rulebase~v2.2.1 . Data: https://sc1.checkpoint.com/documents/latest/APIs/data/v2.2.1/dynamic/apis.json (and the same path for v1.5, v1.6, v1.7, v1.8, v1.9, v2, v2.1); examples: https://sc1.checkpoint.com/documents/latest/APIs/data/v2.2.1/dynamic/examples.json | Command `show-access-rulebase`; objects `QueryAccessRulebaseRequest`, `HitsSettingsRequest`, `HitsReply`, `AccessRuleReply`, `HitCountGlobalPropertiesRequest`, `ClusterRequestNew`, `GatewayCkpRequestNew`, `VsxClusterReply`, `VsxGatewayReply`, `LegacyVirtualSystemReply`; example "show-access-rulebase with hits" |
| HFA81 | R81 Jumbo Hotfix Accumulator, Take 72 | https://sc1.checkpoint.com/documents/Jumbo_HFA/R81/R81.00/Take_72.htm | Resolved-issues table |
| HFA8110 | R81.10 Jumbo Hotfix Accumulator, Take 171 and "List of all Resolved Issues" | https://sc1.checkpoint.com/documents/Jumbo_HFA/R81.10/R81.10/Take_171.htm and https://sc1.checkpoint.com/documents/Jumbo_HFA/R81.10/R81.10/R81.10-List-of-all-Resolved-Issues.htm | Resolved-issues tables |
| HFA8040 | R80.40 Jumbo Hotfix Accumulator, "List of all Resolved Issues" | https://sc1.checkpoint.com/documents/Jumbo_HFA/R80.40/R80.40/R80.40-List-of-all-Resolved-Issues.htm | Resolved-issues table |
| SK155832 | sk155832, Jumbo Hotfix Accumulator for R80.20SP (publicly readable) | https://support.checkpoint.com/results/sk/sk155832 | Resolved-issues table |
| SK138033 | sk138033 "Hit Count stays at 0 for some rules" (body requires login; title and symptom text are public) | https://support.checkpoint.com/results/sk/sk138033 | Public symptom lines only |

Tried and **not readable or silent** (recorded so the gap is not re-researched blindly):

- sk79240 "Hit Count debugging" (https://support.checkpoint.com/results/sk/sk79240): body requires login; only title and
  product/version metadata are public (Security Gateway, Security Management Server, Multi-Domain Security Management
  Server; R81 to R82). Its contents are UNKNOWN.
- sk138033 body, sk170675 (referenced by SK155832 for the Virtual System issue) and sk177265 (referenced by HFA8040 for
  CSV export): body not read (login). Contents UNKNOWN.
- sk166717 "Check Point R81 Known Limitations" (https://support.checkpoint.com/results/sk/sk166717): readable; no
  hit-count text was found in it.
- R81.20 ClusterXL Administration Guide PDF
  (https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_ClusterXL_AdminGuide/CP_R81.20_ClusterXL_AdminGuide.pdf,
  378 pages) and R81.20 VSX Administration Guide PDF
  (https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_VSX_AdminGuide/CP_R81.20_VSX_AdminGuide.pdf,
  422 pages): full-text search for "hit count", "hitcount" and "hit-count" finds **zero** occurrences.
- R81.20 Multi-Domain Security Management guide, R81.20 and R82 Jumbo per-take pages other than those listed: HTTP 404 at
  the URLs tried; not read.

**Grades.** HIGH = stated explicitly in an official source. MEDIUM = implied by official text, an official example or
the official API schema, without an explicit statement. UNKNOWN = no official text found.

## 2. Repository facts that frame the findings (verified 2026-12-16)

| Fact | Where |
|---|---|
| The Check Point hit read is `show-access-rulebase ... show-hits true` with **no `hits-settings`** (no `from-date`, `to-date` or `target`) | `V121__policy_hit_counts.sql`, `V130__cp_policy_access_layer_uid.sql`, `CpPolicyGates.java`, `CheckPointPolicyCollector.java`, `CpPolicyParallelCollection.java` |
| The mapper reads `hits.value`, `hits.first-date`, `hits.last-date`, `hits.level`; it sets `source` `mds` and builds `firewalls[]` as an **empty list by construction** | `PolicyHitCounts.checkPoint` (`ui2/worker-policy/.../PolicyHitCounts.java`) |
| The mapper keeps `level` only when it is `zero`, `low`, `medium` or `high`; any other value becomes null | same method |

Consequence for the S2 observation "the per-gateway breakdown (`hitCounts.firewalls`) is empty for all of them": for
Check Point the empty list is a **product fact**, not a vendor signal. It says nothing about which gateways or members
reported (see finding 4.4: the vendor reply has no per-target field to fill it from).

## 3. Findings

### 3.1 Item 1 -- how the management server obtains hit counts, and what `hits.value` sums

| # | Finding | Source (exact text) | Grade |
|---|---|---|---|
| 1.1 | The management server collects hit data from supported gateways, version R75.40 and higher. | SM8120 / SM81 / SM82: "When you enable Hit Count, the Security Management Server collects the data from supported Security Gateways (version R75.40 and higher)." | HIGH |
| 1.2 | The data is held in the management server database for a configurable retention period and is what the "Hits" column shows. | SM8120 "Enabling or Disabling Hit Count": "Keep Hit Count data up to - Select one of the time range options. The default is 3 months. Data is kept in the Security Management Server database for this period and is shown in the Hits column." Same sentence in API `HitCountGlobalPropertiesRequest.keep-hit-count-data-up-to`. | HIGH |
| 1.3 | Hit counting is independent of logging. | SM8120: "Hit Count works independently from logging and tracks the hits even if the Track option is None." | HIGH |
| 1.4 | The "Hits" value is a **total accumulated over gateways**; unsupported gateways and gateways with Hit Count disabled are not accumulated. | SM8120 "Configuring the Hit Count Display": "Value - Shows the number of matched hits for the rule from supported Security Gateways. Connection hits are not accumulated in the total Hit Count for: Security Gateways that are not supported; Security Gateways that have disabled the Hit Count feature". TP8210: "Value - Shows the number of hits for the rule on the supported Security Gateways." | HIGH (for the SmartConsole Hits column) |
| 1.5 | API `hits.value` is the same quantity as the SmartConsole Hits column, and without `hits-settings.target` it covers all contributing gateways. | No explicit statement. Implied by: the API retention property uses the same "shown in the Hits column" sentence (1.2); `hits-settings.target` is described "Target gateway name or UID." (a per-target filter implies the unfiltered value spans targets); `HitsReply.value` description is "N/A". | MEDIUM |
| 1.6 | Whether a contributing "gateway" in that total is a **cluster member** or the **cluster object**. | Not stated in any source read. The Hit Count enable switch is a property of the cluster object (API `ClusterRequestNew.hit-count`: "Hit count tracks the number of connections each rule matches.", default `true`) and of the gateway object (`GatewayCkpRequestNew.hit-count`, same text); no member-level switch exists in the API schema. That locates the **switch**, not the aggregation. | UNKNOWN (aggregation); MEDIUM (switch is per cluster object) |
| 1.7 | Gateway-to-management push interval and the update cadence of the management hit-count database. | No official text found. The only official update action is SmartConsole "Hit Count > Refresh" (SM8120 "To update the Hit Count in a rule"), whose effect is not described. sk79240 ("Hit Count debugging") may cover it but is login-gated. | UNKNOWN |

### 3.2 Item 2 -- ClusterXL, VSX, Maestro / Scalable Platforms

| # | Finding | Source (exact text) | Grade |
|---|---|---|---|
| 2.1 | ClusterXL active/standby: whether counts are per member and summed or per cluster object, and what a standby member contributes. | The R81.20 ClusterXL guide and the hit-count sections contain no statement (zero occurrences, section 1). | UNKNOWN |
| 2.2 | VSX and Virtual Systems expose a hit-count status per object. | API `VsxGatewayReply.hit-count`, `VsxClusterReply.hit-count`, `LegacyVirtualSystemReply.hit-count`: "Status of rule hit count for FW1." | MEDIUM (a per-object status exists; aggregation not described) |
| 2.3 | On Scalable Platforms, hit data is provided per member and a member can fail to provide it. | HFA81 PRJ-39637 / MBS-15678 and HFA8110 PRJ-39636 / MBS-15678, "Scalable Platforms": "The Hit Count feature may not provide data for non-SMO members on VSX with Kernel 3.10." | HIGH that the defect existed and was resolved in those takes; MEDIUM that members contribute individually |
| 2.4 | Virtual Systems on R80.20SP did not update the rule base hit count; a Jumbo installation could break hit count through a variable set on the SMO. | SK155832: MBS-12620 "Rule base Hit Count is not updated by R80.20SP Virtual Systems (VSs). Refer to sk170675."; MBS-15238 "After a Jumbo Hotfix Accumulator installation, the Rule Base Hit Count does not work correctly because the value of the 'HitCountLogPort' variable is overridden by a different value on the SMO." | HIGH (defect records, old versions) |
| 2.5 | Maestro Security Groups and VSNext: how members are aggregated. | No statement found. | UNKNOWN |

### 3.3 Item 3 -- reset semantics and the meaning of `first-date` / `last-date`

| # | Finding | Source (exact text) | Grade |
|---|---|---|---|
| 3.1 | Retention removes hit data older than the configured period (options 3 months, 6 months, 1 year, 2 years; default 3 months). | API `HitCountGlobalPropertiesRequest.keep-hit-count-data-up-to` valid values "3 months", "6 months", "1 year", "2 years", default "3 Months"; SM8120 "The default is 3 months. Data is kept in the Security Management Server database for this period". | HIGH |
| 3.2 | Consequently a rule's reported `value` can **decrease** and its `first-date` can **move later** without any reset, as old data leaves the retained period; a last hit older than the retention period is not reported. | Implied by 3.1 together with "shown in the Hits column" and by `hits-settings` "define the range if hits to show" (3.5). No source says it in these words. | MEDIUM |
| 3.3 | Policy install, rule modification, rule move, gateway reboot, management upgrade: whether any of them resets a rule's hit data. | No official statement found. The only related public text is the sk138033 symptom: "Hit Count on specific rules does not increment after they were recently created / re-ordered." (a defect, resolution not readable). Policy install is documented only as the step that makes an enable/disable change effective (4.2). | UNKNOWN |
| 3.4 | Multi-Domain retention has had defects in both directions. | HFA8040 PRJ-42103 / PRHF-25807 and HFA8110 PRJ-42105: "In a Multi-Domain Security Management environment, the HitCount retention mechanism may prematurely remove the HitCount data."; HFA8110 Take 171 PRJ-56540 / PRHF-34752: "In some scenarios, in a Multi-Domain Security Management environment, the Hit Count retention mechanism may not remove the Hit Count data from all the Domains."; HFA8040 PRJ-12855 / PRHF-10453: "Hit count data may not be deleted automatically." | HIGH (defect records) |
| 3.5 | `first-date` and `last-date` semantics (first/last matched connection overall, within the retained period, or within the requested range). | API `HitsReply.first-date` and `HitsReply.last-date`: description "N/A", type `ApiDateReply`. No guide defines them. | UNKNOWN (field presence is not semantic proof) |

### 3.4 Item 4 -- when a gateway does not report hits, and how that shows in the API

| # | Finding | Source (exact text) | Grade |
|---|---|---|---|
| 4.1 | A gateway with Hit Count disabled, or an unsupported gateway, contributes nothing; a zero means only that no **enabled** gateway matched. | SM8120: "Note - If you see a rule with a zero Hit Count it only means that in the Security Gateways enabled with Hit Count there were no matching connections. There can be matching connections on other Security Gateways." TP8210: "There can still be matching connections on Security Gateways with Hit Count disabled." | HIGH |
| 4.2 | Enabling or disabling (globally or per gateway) takes effect only after policy installation. | SM8120: "After you enable or disable Hit Count you must install the Policy for the Security Gateway to start or stop collecting data." | HIGH |
| 4.3 | Hit Count is enabled by default, globally and per gateway/cluster object. | SM8120: "By default, Hit Count is globally enabled for all supported Security Gateways."; API `HitCountGlobalPropertiesRequest.enable-hit-count` default `true`; `ClusterRequestNew.hit-count` and `GatewayCkpRequestNew.hit-count` default `true`. | HIGH |
| 4.4 | The API reply carries **no per-target breakdown**: the `hits` object has exactly `first-date`, `last-date`, `level`, `percentage`, `value`, in every API version read (v1.5 to v2.2.1). A non-reporting gateway therefore cannot appear as an empty per-target list; it can only lower the total. | API `HitsReply` field list. | HIGH (shape); MEDIUM (that a silent gateway shows as a lower or zero total, from 4.1) |
| 4.5 | Whether `hits` is absent, null or zero when no data exists for a rule. | No statement. The official example "show-access-rulebase with hits" publishes a request only, no response. | UNKNOWN |
| 4.6 | Connectivity loss between gateway and management; Management High Availability standby server; per-domain behaviour on a Multi-Domain Server. | No statement, apart from the Multi-Domain retention defects of 3.4 (which imply per-domain hit data, MEDIUM). | UNKNOWN |
| 4.7 | Further documented defects that produce zero or wrong values. | HFA81 PRJ-39229 and HFA8110 PRJ-39230 / PRHF-23466: "In some scenarios, the Hit Count column on the NAT policy shows zero hits on all rules, even though there are hits."; HFA8110 PRJ-51477 / PRHF-31427: "When searching in a large Rule Base, the "Hits" column in the returned results may show the value "0" or an incorrect value." | HIGH (defect records) |
| 4.8 | NAT and HTTPS Inspection support thresholds. | SM8120: "From R81, Hit Count is also supported in the NAT Rule Base (requires Security Gateways R81 and higher)."; TP8210: "For HTTPS Inspection, Hit Count is supported from R82.10 Security Gateways and above." | HIGH |

### 3.5 Item 5 -- `hits-settings` time frame and its default

| # | Finding | Source (exact text) | Grade |
|---|---|---|---|
| 5.1 | `show-hits` is a boolean; `hits-settings` is an object with `from-date`, `to-date` and `target`. | API v2.2.1 `QueryAccessRulebaseRequest`: `show-hits` "Show hitcount data."; `hits-settings` "Hitcount settings, define the range if hits to show." (v1.5 to v1.9 print "N/A" for both). `HitsSettingsRequest`: `from-date` and `to-date` "Format: YYYY-MM-DD, YYYY-mm-ddThh:mm:ss."; `target` "Target gateway name or UID." | HIGH |
| 5.2 | The default of each `hits-settings` field is the empty string; the meaning of an omitted range or target is not stated. | API `HitsSettingsRequest` `default-value` "" for all three; no description of the empty case. | HIGH (default value); UNKNOWN (its meaning) |
| 5.3 | The requested time frame bounds the returned hits. | API "define the range if hits to show"; SM8120 rule menu "Timeframe - Select All, 1 day, 7 days, 1 month, or 3 months"; official example request "show-access-rulebase with hits" with `from-date`, `to-date` and `target` `<GATEWAY>` (no response published). | MEDIUM |
| 5.4 | No query can see beyond the retention period (finding 3.1). | Implied by 1.2 and 3.1. | MEDIUM |
| 5.5 | `level` valid values in the API include `very high` and `zero hit count level`; SM8120 defines the bands "Zero 0 hits, Low < 10 %, Medium 10-70 %, High 70-90 %, Very High > 90 % of the Hit Count range", where "The Hit Count range = Maximum hit value - Minimum hit value (does not include zero hits)". | API `HitsReply.level` valid values; SM8120 "Hit Count Level" table. | HIGH |

## 4. Mapping onto the counter-samples contract

### 4.1 Section 3 (reset detection and window rules)

- **Changed: the Check Point value is not a monotonic counter.** Findings 3.1, 3.2, 5.3 and 5.4 make the value a total
  over a retained (and possibly requested) period. A decrease of `hits`, a later `first-date` or a vanished
  `last-date` therefore has a **documented non-reset cause** (retention ageing), as well as documented defect causes
  (3.4, 4.7) and the enable/disable-plus-install cause (4.1, 4.2). The section 3 markers `HITS_DECREASED`,
  `LAST_HIT_BACKWARDS` and `FIRST_HIT_FORWARD` stay fail-closed (they only end windows), so nothing becomes unsafe;
  but for Check Point they must not be worded as "reset", and they are expected to fire routinely once a rule's
  oldest hit leaves the management retention period. Whether a Check Point sample series can ever produce a long
  window is therefore itself to be measured in the sampling month.
- **Settled: the "Check Point cluster members" row's evidence shape.** "One management-reported value per rule, no
  per-gateway breakdown" is now vendor-documented (4.4, HIGH), so `target_ref` = digest of `mds` matches the
  vendor reply. A per-gateway Check Point sample would need `hits-settings.target` per gateway, which changes the
  gated command text; that is a network-device command gate item and is **not proposed here**.
- **Still open: member aggregation and reset.** Active/standby contribution (2.1), Maestro/VSNext (2.5), and reset on
  install, rule edit, reboot or upgrade (3.3) remain UNKNOWN. G4 ("a measurement record establishing the aggregation
  and reset behaviour exists") is **not** satisfied by documentation; a Check Point sample window stays `INDICATED`.

### 4.2 Section 9, the 12 questions

| Q | Topic | Effect of this research |
|---|---|---|
| 1 | Sample retention (120 days) | **Informed, still open.** Management keeps hit data 3 months by default (3.1). Product samples are the only way to see a window longer than the management retention, which argues for a retention at least the unused threshold; the estate's actual retention setting is UNKNOWN (not collected). |
| 2 | Palo Alto together with Check Point | Unaffected. |
| 3 | Who reads samples | Unaffected. |
| 4 | Switch-on at deploy or by the PO | Unaffected. |
| 5 | Rule key digest | Unaffected. |
| 6 | Palo Alto `SUPPORTED` on "no reset observed"; Check Point `INDICATED` until a measurement record | **Check Point half confirmed, reason changed.** Check Point stays `INDICATED`, now also because the value is a retained-period total (3.2), so "no reset observed" is the wrong vocabulary for it, not only because aggregation is unknown. Palo Alto half unaffected. |
| 7 | Store `first_hit` (and Palo Alto `modifiedAt`) | **Changed for Check Point.** `first-date` semantics are UNKNOWN (3.5) and, if range-bounded, it moves later as data ages (3.2); storing it is still cheap evidence, but `FIRST_HIT_FORWARD` is not a reset signal for Check Point. `modifiedAt` unaffected. |
| 8 | `MAX_GAP` 72 hours | **Still open; no vendor basis.** The gateway-to-management update cadence is UNKNOWN (1.7); measure in the sampling month. |
| 9 | Foreign key to `policy_snapshot` | Unaffected. |
| 10 | Daily cap of 24 sampled collections | **Informed.** With an unknown management update cadence (1.7), more frequent samples may repeat the same management data; the cap costs no evidence that is known to exist. |
| 11 | Thinning old samples | Unaffected. |
| 12 | Partial Palo Alto collection | Not applicable to Check Point; the Check Point reply has no per-target part to be partial (4.4), so a silent gateway is invisible in the total (4.1). |

### 4.3 I10's caveat "Check Point cluster aggregation not established"

- **Narrowed.** Established (HIGH): the value is a total over supported gateways with Hit Count enabled; disabled or
  unsupported gateways add nothing; a zero means no match on enabled gateways only; the data is bounded by a
  management retention period (default 3 months).
- **Still not established (UNKNOWN):** whether that total is per cluster member and summed or per cluster object; what
  a standby member contributes; Maestro/VSNext aggregation; what resets a rule's data; the meaning of an omitted
  `hits-settings` range; the meaning of `first-date` / `last-date`; the management update cadence.

### 4.4 Contradictions and risks reported (not reconciled here)

1. **I10 grade wording.** `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` (FROZEN) section 9 item 2 and section 9.2
   make I10 `SUPPORTED` "as the manager reports it", and `PolicyInsights` emits I10 as `SUPPORTED`; the S2 result record
   says "I10 stays INDICATED" and `POLICY_INSIGHTS_P1_NOTES.md` says every I10 is `INDICATED`. The FROZEN design ranks
   higher; this record does not edit either document and reports the disagreement for the Product Owner.
2. **Threshold longer than the management retention (risk for the PO).** D3 set the unused threshold to 180 days. With
   the documented default retention of 3 months (3.1), the manager cannot report a hit older than about 3 months
   (5.4, MEDIUM), so a rule last hit 4 months ago may be reported with zero hits and no last-hit date and be shown as
   "unused" under a 180-day threshold. The estate's retention setting is UNKNOWN; reading it
   (`show-global-properties`, field `hit-count`) would be a new read and needs the network-device command gate and a
   PO decision. Not proposed or run here.
3. **Silent zero (risk for the PO).** Under the section 9 item 2 presentation, a manager-reported zero is shown as
   "unused"; findings 4.1 and 4.7 document conditions in which a zero does not mean no traffic (Hit Count disabled on a
   gateway or cluster, unsupported gateway, NAT and search defects). The product cannot see these conditions from the
   current read (4.4).
4. **Product-side gaps found while verifying (no change made, docs-only lane).** (a) `PolicyHitCounts.checkPoint`
   drops the documented `level` values `very high` and `zero hit count level` to null (5.5); `level` is display-only
   here, so the effect is a missing level label, not a wrong count. (b) The S2 statement that `hitCounts.firewalls` is
   empty describes the product's construction for Check Point, not a vendor answer (section 2).

### 4.5 What the S2 gap rules (38 Check Point rules) can and cannot be explained by

Documented candidate causes, none attributed to any specific rule: hit data not accumulated from a gateway or cluster
with Hit Count disabled or unsupported (4.1); defect classes (2.3, 2.4, 4.7, and the sk138033 symptom for recently
created or re-ordered rules); the unknown gateway-to-management cadence (1.7) for the 8 timing and 13 older-last-hit
cases. Which cause applies is UNKNOWN; establishing it needs real-environment evidence, not documentation.

## 5. Next actions (recommendations; nothing here is decided)

1. PO: read section 4.4 items 1-3 and decide whether I10's presentation needs a retention or "Hit Count disabled"
   caveat, and whether to request a gated read of the management hit-count retention setting.
2. Counter-samples contract: when it is next revised, carry section 4.1 and 4.2 (marker wording for Check Point,
   questions 1, 6, 7, 8, 10, 12) into its sections 3 and 9; it stays `DRAFT -- DO NOT FREEZE` until the PO answers.
3. A firewall-team member with a Check Point support account may read sk79240, sk138033, sk170675 and sk177265; their
   text would be the next official evidence for items 1.7, 2.1 and 3.3.
