<!-- RECOVERED PARTIAL 2026-12-07 from the Antigravity session transcript that read this file on 2026-12-03; the original lived only in the deleted worktree nexus-design-policy-ux. 102 of 409 lines recovered. -->
**Status:** DRAFT - external consultation, recovered 2026-12-07; not implementation authority.

#!/bin/bash
# Fetch NEW pipeline-watchdog alerts from HOST-A (~/pipeline-state/alerts.jsonl) and print them as WATCHDOG lines, so the
# supervising waiter (ayyas-waiter.sh) treats them as an EVENT. Quiet and exit 0 when no host is configured, the host is
# unreachable (bounded 15 s) or nothing is new. Cursor: $OPS_STATE/.watchdog-cursor (the `at` of the newest alert seen).
. "$(dirname "${BASH_SOURCE[0]}")/ops_lib.sh"
HOST="${NEXUS_HOST:-$(head -1 "$HOME/.config/nexus/hosta" 2>/dev/null)}"
[ -n "$HOST" ] || exit 0
CUR=$OPS_STATE/.watchdog-cursor
raw=$(ssh -o ConnectTimeout=5 -o BatchMode=yes "$HOST" 'tail -n 100 ~/pipeline-state/alerts.jsonl 2>/dev/null' 2>/dev/null & p=$!; \
      ( sleep 15; kill $p 2>/dev/null ) >/dev/null 2>&1 & wait $p 2>/dev/null) || exit 0
[ -n "$raw" ] || exit 0
printf '%s\n' "$raw" | python3 -c '
import json, sys
cur_file = sys.argv[1]
try: cur = int(open(cur_file).read().strip() or 0)
except (OSError, ValueError): cur = 0
top = cur
for ln in sys.stdin:
    try: a = json.loads(ln)
    except ValueError: continue
    if a.get("at", 0) > cur:
        top = max(top, a["at"])
        print("WATCHDOG: %s %s -- %s" % (a.get("code"), a.get("subject"), a.get("detail")))
if top != cur:
    open(cur_file, "w").write(str(top))
' "$CUR" 2>/dev/null
exit 0

> **[Recovery gap: lines 28-334 of the original were not recovered.]**

| D3 | Remove the `assured` percentage from the screen, keeping it in the export? | Yes. Two percentages with stated denominators are enough. |
| D4 | Show the reason for a gap as closed-enum operator wording, reversing the "never an internal cause" rule of the earlier review (C2)? | Yes. Gate references appear only in the expanded Evidence gaps group. |
| D5 | Add a cross-vendor requirement id to the control catalog? | Not now. Group by framework clause first and see whether it is enough. |
| D6 | One severity scale for Policy, Changes and Compliance: `CRITICAL` red filled, `HIGH` red outlined, `MEDIUM` amber, `LOW` neutral, and no use of `attn` for severity? | Yes; build it once as a shared pill. |
| D7 | Count a failed evaluation and a never-read firewall on the screen as `outside the totals` (F2, F5), which changes what "118 of 122" is compared against? | Yes. It is the fail-closed reading of the brief's first law. |

---

## 9. Visual harmony with the two sibling designs

| Shared rule | Source | Compliance application |
|---|---|---|
| Unknown is hatched or carries the word; never green, blank or a bare 0 | Policy §4.1 | No-evidence bar segment, tile, pill, lane, unassessed rows. |
| Red marks a fault; green marks a verified state; counts are neutral | Policy §4.8 | Pass counts lose their green ink; the lane is red only for failing checks. |
| Every count names its scope | Policy §4.7 | Tiles say `evidenced` or `all checks`; a framework pill re-bases them. |
| Collapsing hides explanations, never counts | Policy §4.5 | Tooltips hold definitions; figures and the hatch stay visible. |
| One-row sticky toolbar, immediate apply, removable chips | Policy §3.6, D5 | Section 3.4. |
| 48 px scope row with left scope, middle facts, right actions | Policy §3.1 (`shell/ScopeBar.tsx`) | The Compliance title row uses the same slot component. |
| Meter, tile and disclosure primitives | Policy S3 (`PolicyEvidenceStrip.tsx`) | Compliance needs the same tile and meter. Build them in `shell/`, not under a Policy name; whichever slice lands first creates them. |
| Unknown and unsupported are different renderings | Changes B2 | `No evidence` (hatched) against `Not assessed` and `Not applicable` (neutral words). |
| Reason codes are closed enums with fixed wording | Changes A4 | Section 6.2. |

**One shared change in `shell/Charts.tsx`:** `StackedBar` gets a per-part `hatched` flag. The Overview's compliance bar uses the same component and takes the same change.

---

## 10. Invariants every slice's tests assert

1. Pass + fail + no evidence equals the total at every level shown: tile, pill, group header, row, firewall row.
2. A no-evidence check is in no pass-rate denominator and no fail count.
3. Every percentage exposes its denominator in its tooltip and accessible name.
4. A failed read renders hatched `UNKNOWN`, never 0.
5. A selected framework changes every figure below it.
6. A firewall that failed evaluation or was never assessed is counted on screen, outside the totals.
7. The gap reasons inside the totals add up to the no-evidence count.
8. Joins use opaque ids; a name is displayed exactly as the API returned it.
9. A requirement group states when a control can appear in more than one group.
10. Colour is never the only cue: lane, pills and bar segments all have words or accessible names.

---

## 11. Delivery slices

Each slice is independently shippable and revertible by one commit. No slice adds or changes a device command.

| # | Slice | Layer and files | Tier | Risk |
|---|---|---|---|---|
| **C1** | **Header, stat strip, framework pills.** Compact `KpiCard`, pills that filter, hatched bar part, filters written to the address, vocabulary (D2), failed-refresh alert. | `ui2/frontend/src/screens/ComplianceScreen.tsx`, `shell/KpiCard.tsx`, `shell/Charts.tsx` | Sonnet | Low |
| **C2** | **Controls table.** One-row toolbar, `Has gaps`, new row, lane, group by family and requirement, family table removed, device-scoped outcome column. | `ComplianceScreen.tsx`; new `screens/ComplianceControlsTable.tsx`, `screens/complianceModel.ts` (pure grouping and counts) | Sonnet | Medium |
| **C3** | **Drawer, guidance, export.** 720 px drawer with four sections, guidance de-duplicated, `ComplianceGuidance` layout, audit export moved and neutralised. | New `screens/ComplianceControlDrawer.tsx`; `ComplianceGuidance.tsx`, `complianceReport.ts` | Sonnet | Low to medium |
| **J1** | **Overview honesty.** Newest and oldest evaluation time, failed-evaluation count, distinct critical-failing firewalls by id, critical count per framework; the fallback result marked as failed instead of empty. | `ComplianceService.java`, `adminApi.ts` types | Sonnet (Java) | Medium: changes what the fallback returns |
| **J2** | **Device roll-up and gap reasons.** `GET /api/v2/compliance/devices`; closed reason enum emitted by the three evaluators; reason on control-detail rows; route registered under `DEVICE_READ`; masking sweep. | `ComplianceService.java`, `ComplianceController.java`, `SecurityWebMvcConfig.java`; worker `compliance/model/ReasonCode.java` and the three evaluators | Sonnet, with a higher-tier review of the reason semantics | Medium |
| **C4** | **Firewalls view.** Needs J2. | New `screens/ComplianceFirewallsView.tsx` | Sonnet | Low |
| **C5** | **Evidence gaps view.** Needs J2. | New `screens/ComplianceGapsView.tsx` | Sonnet | Low |
| **T1–T5** | **Tests for each slice**, listed below. | `ui2/frontend/tests/`, `e2e/` | Haiku | — |

**Order:** C1, C2, C3 can start at once and need only D1–D3 and D6. J1 can run in parallel. J2 needs D4 and D7, then C4 and C5.

**J2 note.** Stored evaluations are reused until the rule-set fingerprint changes or six hours pass. The reason codes change the evaluation output, so the catalog version must change with them, or old results without codes will be served for up to six hours.

### Test impact (Haiku slices)

| Slice | Existing tests that change | New tests |
|---|---|---|
| T1 (C1) | `ComplianceScreen.test.tsx` (framework cards, `Re-check`, KPI labels, CIS-totals remark, badge wording); `ComplianceTriage.test.tsx:116` (zero gaps neutral); `DesignLanguageComponents.test.tsx` (compact `KpiCard`) | Pill filters tiles and table; failed read is hatched `UNKNOWN`; invariants 1–5. |
| T2 (C2) | `ComplianceScreen.test.tsx` (family table, family filter); `ComplianceTriage.test.tsx` (vendor pills, sticky bar, row vendor); `Phase2Followups.test.tsx:86-112` (device chip and outcome words); `e2e/screens.spec.ts:58`; `e2e/key-views.spec.ts:73-74` | `complianceModel` unit tests for grouping and `Has gaps`; invariants 1, 9, 10. |
| T3 (C3) | `ComplianceTriage.test.tsx:99` (drawer width); `ComplianceScreen.test.tsx:84-131` (export, guidance); `ComplianceGuidance.test.tsx` | Guidance shown once per distinct text; formula neutralisation in the audit file; mask line present. |
| T4 (J1, J2) | `ComplianceService` unit tests for the fallback path | Failed evaluation counted, not dropped; reasons sum to `data_gaps`; aiview sweep for the new route. |
| T5 (C4, C5) | — | Unassessed rows present and hatched; row click sets `?device=`; invariants 6–8. |

**Every slice:** frontend unit suite, the Playwright specs it names, and the repository privacy gate. Sign-off screenshots are taken under `aiview`. C1–C5 reach `AUTOMATED_VALIDATED` at most until the PO signs off the screens in aiview.

---

**Not verified:** nothing was rendered or run. Heights and row counts are arithmetic from `sx` values. I did not confirm what the four unassessed devices are, whether `observed_value` and `message` are masked for addresses, or whether the `tests/fixtures/uitest/` rule in `AGENTS.md` applies to the Java overview payload that J1 extends. `MetricGrid` and the Estate compliance screen were read only in part.
