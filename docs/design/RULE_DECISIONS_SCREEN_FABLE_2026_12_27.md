<!-- Fable consultation 2026-12-26T21:37:43Z, model claude-fable-5-2; unaltered output -->

# Rule decisions screen: design from the operator's work backwards

Status: DRAFT. Reviewer's answer; it authorizes nothing. Read: both masked pictures, `PolicyRuleDecisions.tsx`, the card strip in `PolicyInsightsTab.tsx`, and the 2026-12-26 decision record. I did not open the rule change jobs contract, so the "later" items that touch it rest on your brief's summary of it.

## 1. The thinking

**What the screen assumes.** Its reader is an analyst who wants to browse our classification: eight tabs in the order of our codes, each a table sorted by a size nobody can picture ("110.7 quintillion"), each row ending in a button that leads to another queue. It treats the count per code as the result.

**What is wrong.**
- The operator does not browse classes; they plan one maintenance night. The work order (what first, what depends on what) is nowhere on the screen.
- The page gives twelve numbers for similar words: 146 disable, 92 unused, 220 shadowed, 13 broad, 9 broad. The reader has to work out which is true, and trust is lost before the first row.
- The largest precondition is a grey note under the tabs: with no protected site set, some of the 146 are second-data-center rules.
- A rule's evidence is cut into nine narrow cells, and the answer to "what exactly do I change" sits on another screen.
- The operator's own output (their decision, the ticket, the list of UIDs to hand over) has no place, so it goes back into a spreadsheet.

**The one idea.** The screen is a work plan, not a classification: one sentence of result, the steps in the order of work, and per rule one line that opens in place and shows old against new with its evidence. The codes become the reason inside a line, never the navigation.

## 2. The difference

| # | Today | Proposed | Reason |
|---|---|---|---|
| 1 | Title and "1,008 rules assessed" | One result sentence, with "if done" and "if not" | The report they liked opens this way |
| 2 | Eight tabs in code order | Numbered steps in work order; Keep and Wait folded below | A tab is a class; a step is work |
| 3 | Protected-site note under the tabs | Step 0, a blocker shown on the Disable step | It changes which rules are in the list |
| 4 | Twelve cards with competing counts | One decision bar that sums to 1,008; findings one level down | One word, one number |
| 5 | Sorted by open space, shown as "trillion" | Rule order within a step; open space only inside the opened line, as "source × destination × service" | Order is how the manager is edited; the size is not readable |
| 6 | Nine columns, cells capped at 3 names | One line per rule; opens in place to full cells, old and new side by side | The spreadsheet habit |
| 7 | "Open in Unused" leaves the page | Evidence and its age inside the opened line | The decision is made where the evidence is |
| 8 | No selection; CSV per tab | Checkboxes and a tray: copy numbers and UIDs, CSV, later "Create rule change job" | The hand-over is the product |
| 9 | Rule number is the identity | UID shown and copied; number is position only | Numbers move |
| 10 | Wait and Cannot tell are tabs like the rest | "Not yet" with the date it becomes decidable; "Needs a person" with the missing fact named | Unknown stays visible but is not work for tonight |

## 3. The screen

The split of the 146 into unused and covered is not in the brief; I write `u` and `c`.

```
POL-VORTEX-8582 · collected 26 Dec 2026 12:38 (12 h ago) · management intent, not runtime

Of 1,008 rules, 281 can be closed or narrowed in one maintenance night.
If done: 146 rules stop accepting, 135 accept less. If not: they stay open as they are.
Proposals only. Counters are the manager's; confirm in the traffic log.

[ Disable 146 | Narrow 107 | Service 27 | Log 1 | Not yet 150 | Needs a person 119 | Keep 458 ]  = 1,008

LOOK FIRST
 ! No protected site is chosen. Rules of a second data center may be among the 146.   [Choose site]
 ! 8 rules wait behind a rule in this plan; narrowing it can send traffic to them.
 ! 109 rules have a user group as source; their width is judged without it.

PLAN
 0  Choose the protected site                         not done · blocks step 2
 1  Turn on logging                 1 rule            evidence starts the day it is on
 2  Disable                       146 rules           u no hit in 180 d · c covered by an earlier rule
 3  Narrow                        107 rules           needs a traffic log per rule
 4  Change the service             27 rules           dynamic port range
 5  Install and check                                 on the manager; not done here
 6  Come back                     150 rules           142 changed in the last 60 d · 8 behind step 3

▾ 2  Disable · 146        [Select all] [Copy numbers + UIDs] [CSV]   Filter [________]
 ☐ 39    uid 7f3a…  OBJ-HELIOS-8941      no hit in 180 d             ⚠ confirm in log
 ☑ 2228  uid c91e…  OBJ-YANKEE-5442      no hit in 180 d             ⚠ confirm in log
   ┌──────────────────────────────────────────────────────────────────────────┐
   │ Source       ADDR-NOVEMBER-6954, ADDR-ROMEO-574, ADDR-BRAVO-1501         │
   │ Destination  ADDR-GOLF-8650, ADDR-CYGNUS-8901, ADDR-VORTEX-3004          │
   │ Service      ANY                                                         │
   │ Proposed     disable; delete 7 days later through a rule change job      │
   │ Evidence     0 hits in the manager's counter · read 26 Dec 12:38         │
   │ Not proven   that no traffic uses it. Counter only, no log read.         │
   │ Logged       yes        Opens  3 sources × 3 destinations × any service  │
   │ [Open rule] [Search the traffic log]                                     │
   └──────────────────────────────────────────────────────────────────────────┘

▾ 3  Narrow · 107
 ☐ 1834  uid 20bd…  RULE-INDIA-5448      source wide · destination wide    last hit 26 Dec 11:51
   ┌──────────────────────────────────────────────────────────────────────────┐
   │              NOW                          PROPOSED                       │
   │ Source       ANY                          from a log: none read yet      │
   │ Destination  ANY                          from a log: none read yet      │
   │ Service      SVC-QUEBEC-494, GRP-UNIFORM-1854, SVC-DARIUS-479, +1        │
   │              (not wide)                   unchanged                      │
   │ Evidence     used; last hit 26 Dec 11:51 · counter read 26 Dec 12:38     │
   │ Not proven   that the wide part is unwanted                              │
   │ Hides        rules 1840, 1851 wait behind this one                       │
   │ [Narrow from a log] [Open rule]                                          │
   └──────────────────────────────────────────────────────────────────────────┘

▸ 6  Come back · 150
 –  412   uid a04c…  RULE-KILO-2210       changed in the last 60 d
   ┌──────────────────────────────────────────────────────────────────────────┐
   │ Why not now  changed in the last 60 days; its counter is too young       │
   │ Decidable    date not available yet (later: change date + 60 d)          │
   │ Not proven   that the rule is fine                                       │
   └──────────────────────────────────────────────────────────────────────────┘
 –  1840  uid 5d17…                       behind rule 1834, which changes in step 3

▸ Needs a person · 119    109 user-group source · 10 cell unreadable
▸ Keep · 458              nothing found in what was read; not proof of safe
```

After the operator picked rules, a bar stays at the bottom:

```
┌────────────────────────────────────────────────────────────────────────────────┐
│ 25 picked: 24 disable · 1 logging      ⚠ protected site not chosen             │
│ [Copy numbers + UIDs] [CSV of picked] [Clear]    (later) [Create rule change job]│
└────────────────────────────────────────────────────────────────────────────────┘
```

- **Picked lines** keep a mark in the list.
- **Step headers** show "24 of 146 picked".
- **Mixed kinds** are split per step when copied, because a rule change job takes one kind of change.

## 4. What disappears, and where it goes

- **The eight tabs** become steps 1–4, "Come back", "Needs a person" and "Keep". "Protected site (0)" is not a list; it is step 0, and once set it becomes a line inside Keep.
- **The Opens column** moves inside the opened line; open space remains the tiebreak only.
- **The Name column, the Next step column and the 3-name cap** go; the opened line shows full cells.
- **Unused 92, Shadowed 220, Broad scope 13, Risky rules 9** stop being top-level numbers. They are evidence. Each appears as the reason on a rule line, and the queues remain reachable from "Findings" (a second tab beside the plan) and from the "Evidence" link of an opened rule. Under Findings each card states in one line why it differs from the plan (for example "92: last-hit date only; the plan's 146 also counts covered rules").
- **All insights 9,077 and Not evaluated 35** go to Findings; they count findings, not rules.
- **Expired or expiring 7** becomes a "Look first" line now; later it is its own step.
- **Disabled 1,605** is outside the 1,008 (enabled accept rules). It becomes a later step, "Clean up: delete disabled rules", fed by rule change jobs.
- **Reorder & merge 50 and Objects** move to a "Housekeeping" group under Findings; they are not maintenance-night work.
- **Saved proposals 0** becomes the tray, once picks are stored.

**Conflict to resolve.** The 2026-12-26 record says the lists and counts "stay as they are". I propose moving them one level down, not changing them. That is still a presentation change the Product Owner must approve; I do not treat it as decided.

## 5. First version, and later

**First version (today's API, no server change):**
- Result sentence, decision bar, "Look first" and the plan steps, from the counts and `protectedSites`.
- One line per rule, opened in place, with full cells, reasons, cautions, related rules, hits, last hit, logged and the collection time.
- Selection held in the browser; copy numbers and IDs; CSV of the picked rules built in the browser.
- The "Proposed" column for Narrow says "from a log: none read yet" and links to the existing narrowing.

Two things to check first: whether `ruleId` is the manager's UID the operator reads, and whether the unused/covered split can come as a count. If not, both are the first server additions. Rule order within a step also needs a server sort option, since today's order is open space.

**Later, in order of value:**
1. The operator's decision per rule, stored: free words, ticket number, "do not touch" marker, empty meaning not looked at. This replaces the spreadsheet.
2. Picked rules to a rule change job (disable, then delete after 7 days), with the ticket in the rule comment.
3. The log-derived proposal shown in the "Proposed" cells, with the log's range and age.
4. The date a waiting rule becomes decidable (needs the change date per rule).
5. Decisions with a remark for user-group sources (already decided today).
6. Owner of the addresses and alternatives per rule (IPAM).
7. Steps for expired rules and for deleting disabled rules.

## 6. The strongest argument against this

A plan claims more than a list. "281 can be closed in one night" reads as a promise, while the evidence is a manager counter that proves nothing about traffic, and the protected site is not even set. A list of candidates is honest about being raw material; a numbered plan invites the operator to execute it. The hand-made report was credible because a person had checked each rule; the screen copies its form without that work. Second, one policy's cleanup week may not be how the other 110 are worked.

**What I would measure:**
- **Reversals.** Share of rules disabled from this screen that are re-enabled within 30 days, against rules disabled by the spreadsheet path. If it is higher, the plan framing is overselling.
- **Unopened picks.** Share of picked rules whose line was never opened before copy. If most are picked blind, the evidence is being skipped.
- **Step use.** Whether operators follow the steps or filter across them (by section, by owner). If they mostly filter, the right structure is a sortable list with a decision column, and the steps should become a filter.
- **Spreadsheet survival.** Whether "CSV of all" is still the first click after a month. If it is, the screen is still an export source, not the workplace.


<!-- stderr -->
Warning: no stdin data received in 3s, proceeding without it. If piping from a slow command, redirect stdin explicitly: < /dev/null to skip, or wait longer.
