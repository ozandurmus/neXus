# Policy Insights Flow 12 prerequisite: rule ordering best practices and hit-count caveats, official vendor documentation research

**Status: RESEARCH RECORD (2026-12-20, sources re-verified 2026-12-22). Not a contract, not a decision, not implementation
authority.** It is the mandatory first deliverable of Step 6
(`policy_insights_cleanup__s06_rule_ordering_recommendation`) in
`docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md` (FROZEN, PO 2026-12-18, sections 12.6 and 16) and
`docs/design/PO_DECISION_RECORD_2026_12_18_POLICY_INSIGHTS_CLEANUP_WORKFLOWS.md` (Q33: read-only rule ordering
recommendation only; no automatic reorder, no mutation stage).

No device command was run and no device or host was reached. Sources are official Check Point and Palo Alto Networks
publications only. A claim that no page read states is marked `UNKNOWN` (`AGENTS.md` "Vendor semantics law").

The 2026-12-20 draft of this record cited two pages that answer HTTP 404 (an R82 "Access Control Policy" page and a
Panorama 11.1 "Manage Policies" page) and attributed three statements to the PAN-OS "View Policy Rule Usage" page that
the page does not make (hit count by UUID, no Panorama usage for local rules, HA timestamp reset). Those citations and
statements are removed.

## 1. Sources read (2026-12-22 unless noted)

### Check Point

| Id | Source | URL |
|---|---|---|
| CP-LAYERS | R81.20 Security Management Administration Guide, *Ordered Layers and Inline Layers* | https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_SecurityManagement_AdminGuide/Content/Topics-SECMG/Ordered-Layers-and-Inline-Layers.htm |
| CP-BASIC | R81.20 guide, *Creating a Basic Access Control Policy* | https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_SecurityManagement_AdminGuide/Content/Topics-SECMG/Creating-a-Basic-Access-Control-Policy.htm |
| CP-BP | R82 guide, *Best Practices for Access Control Rules* | https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SecurityManagement_AdminGuide/Content/Topics-SECMG/Best-Practices-for-Access-Control-Rules.htm |
| CP-HC | R81.20 guide, *Analyzing the Rule Base Hit Count* | https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_SecurityManagement_AdminGuide/Content/Topics-SECMG/Analyzing-the-Rule-Base-Hit-Count.htm |
| CP-API | Management API Reference, `show-access-rulebase` (read from the published data files on 2026-12-16, S7 research record) | https://sc1.checkpoint.com/documents/latest/APIs/index.html#cli/show-access-rulebase~v2.2.1 |
| CP-SK | sk138033 *Hit Count stays at 0 for some rules* (public symptom lines only; solution needs login) | https://support.checkpoint.com/results/sk/sk138033 |

### Palo Alto Networks

| Id | Source | URL |
|---|---|---|
| PAN-SEC | PAN-OS 11.1 Administrator's Guide, *Security Policy* | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/security-policy |
| PAN-DG | Panorama 10.2 Administrator's Guide, *Device Groups* (Device Group Policies) | https://docs.paloaltonetworks.com/panorama/10-2/panorama-admin/panorama-overview/centralized-firewall-configuration-and-update-management/device-groups/device-group-policies |
| PAN-SHADOW | Knowledge base, *What is a Shadow Rule?* | https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClVXCA0 |
| PAN-USAGE | PAN-OS 11.1 guide, *View Policy Rule Usage* | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/monitoring/view-policy-rule-usage.html |
| PAN-TRACK | PAN-OS 11.1 guide, *Track Rules Within a Rulebase* | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/enumeration-of-rules-within-a-rulebase |

## 2. Findings

`HIGH` = stated explicitly in the page named; `MEDIUM` = implied by it.

### 2.1 Check Point

| # | Finding | Source | Grade |
|---|---|---|---|
| CP-1 | Rules are checked top to bottom in a layer and the first match is enforced. A Drop stops matching; an Accept continues to the next Ordered Layer. | CP-LAYERS | HIGH |
| CP-2 | A packet that matches an Inline Layer's parent rule is matched only inside that layer. | CP-BASIC | HIGH |
| CP-3 | Rules that check source, destination and port (network rules) belong higher in the Rule Base; rules that check applications and content below them. An explicit cleanup rule is the last rule of each layer. | CP-BP, CP-BASIC | HIGH |
| CP-4 | Hit Count works independently of logging; default retention is 3 months; a zero count only means no enabled gateway matched. | CP-HC | HIGH |
| CP-5 | The API `hits` object has no per-gateway breakdown. A value can decrease as old data leaves the retained period. | CP-API, S7 research sections 3.3 and 3.4 | HIGH (shape) / MEDIUM (decrease) |
| CP-6 | Public symptom: hit count on specific rules does not increment after they were recently created or re-ordered. | CP-SK | HIGH (symptom) / UNKNOWN (cause, fixed versions) |

### 2.2 Palo Alto Networks

| # | Finding | Source | Grade |
|---|---|---|---|
| PAN-1 | Security rules are evaluated left to right and top to bottom; the first match applies; more specific rules must precede more generic ones. | PAN-SEC | HIGH |
| PAN-2 | Order: shared pre-rules, device group pre-rules (highest level first), local rules, device group post-rules (lowest level first), shared post-rules, default rules. | PAN-DG | HIGH |
| PAN-3 | A shadow rule warning generally indicates a broader rule configured above a more specific one. | PAN-SHADOW | HIGH |
| PAN-4 | Rule usage persists through reboot, dataplane restart and upgrade unless reset or the rule is renamed; it is not synchronized across the firewalls of an HA pair. | PAN-USAGE | HIGH |
| PAN-5 | A rule UUID does not change when the rule is modified; regenerating UUIDs resets the hit data. | PAN-TRACK | HIGH |

## 3. `UNKNOWN` (fail-closed)

| # | Claim not established | Effect on Flow 12 |
|---|---|---|
| U-ORD-1 | A vendor recommendation to place frequently hit rules higher. None of CP-HC, CP-BP, PAN-SEC or PAN-USAGE states one. A search surfaced sk106597 (Check Point rulebase optimization), but its body could not be read, so it is not evidence. | The hit-count category is Overwatch's own criterion (first-match order plus collected counts) and is labelled so on screen and in the report. |
| U-ORD-2 | Throughput, CPU or latency gain of a move, and its effect on SecureXL acceleration or PAN-OS fast path. | No speedup is estimated. |
| U-ORD-3 | A Check Point vendor statement "specific rules before general rules". | For Check Point the unshadow category cites first-match evaluation (CP-1) only. |
| U-ORD-4 | Whether policy install or a reorder resets or delays Check Point hit counts, beyond the sk138033 symptom. | Caveat only. |
| U-ORD-5 | ClusterXL / VSX / Scalable Platform hit aggregation. | Counts are shown as the manager reports them. |
| U-ORD-6 | Safe positioning across Check Point sections or layers and across Panorama device-group boundaries. | Moves stay inside one section; inherited Palo Alto rules are not evaluated. |
| U-ORD-7 | Panorama's view of hit counts for rules configured locally on a firewall. | A missing counter is `UNKNOWN`, never zero. |

## 4. Criteria the Flow 12 engine applies (read-only)

1. **`UNSHADOW_PARTIAL`** (PAN-1, PAN-3; Check Point: CP-1): a partially shadowed rule that `PolicyReorder` (`I7`) proves
   can move above the broader rule with the verdict preserved.
2. **`HIGH_HIT_PROMOTE`** (Overwatch criterion, U-ORD-1; first match CP-1 / PAN-1; counter meaning CP-4 / PAN-4): an
   enabled rule with more collected hits than a rule above it in the same section moves to the highest position that
   (a) is reachable without crossing a conflicting, anchored or unreadable rule and (b) never passes a rule with as many
   or more hits. Each crossed rule is disjoint or has the same verdict (`SAFE`), with `SAFE_INSPECTION_CHANGES` when its
   logging or profile settings differ.
3. **Vendor criterion CP-3 holds by construction:** a Check Point rule with application or content criteria is not
   evaluable by the engine, so it is an anchor: it is never moved and never crossed.
4. **Never claimed:** zero-hit, disabled, scheduled, inherited and unknown-counter rules are counted and not moved. The
   report states that nothing was reordered and that speedups are `UNKNOWN`.
