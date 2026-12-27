<!-- Fable consultation 2026-12-27T05:30:18Z, model claude-fable-5-2; unaltered output -->

# Policy editing engine: one design, version 2

## Status

`DRAFT -- DO NOT FREEZE`. Replaces version 1 (`RULE_WRITER_ARCHITECTURE_FABLE_2026_12_27.md`) as one whole document. It authorizes no request, no schema and no write.

- Read: version 1, both briefs, `NSPM_RESEARCH_2026_12_27.md`, `RULE_WRITER_VENDOR_FACTS_2026_12_27.md`, `POLICY_INSTALL_MODULE_DESIGN_2026_12_26.md`, and lines 26-27 of the rule-decisions record.
- Not read again in round 2: the FROZEN contract and the code; their class names are carried from version 1. Not read at all: the four scripts and the request system (its product and interface are `UNKNOWN`).
- An `UNKNOWN` of version 1 is replaced only where the vendor facts say "documented". Facts marked "module", "excerpt" or "hint" are named as indirect and stay `UNKNOWN` for a freeze.

## 0. What changed against version 1 and why

| # | Version 1 | Version 2 | Why |
|---|---|---|---|
| 1 | Label on the narrowed rule off by default | On; text is a setting; a comment-only change by the engine is not a rule change for the lists | PO answer 1 |
| 2 | Comment `OCO:{request}`, note `{old} OCO:{note}` | New rule: the number alone. Existing rule: old text, one space, number or label | PO answer 1 |
| 3 | `N_{network}_{mask}`, `TCP_{port}`, `T_OCO_{end}` | `N_{network}s{mask}`, `TCP{port}`, `T-{yyyymmdd}`; group names typed by a person | PO answer 2 |
| 4 | End date: mail, then offer a delete | Mail when near and on the day; a prepared disable waits for approval | PO answer 3 |
| 5 | Every order approved in Overwatch | An order from the request system with a proven approval runs inside limits; needs its own decision | PO answer 4 |
| 6 | Widening refused | `EXTEND_RULE` for basis `REQUEST`, with a proof; two selectable label lists | PO answer 5 |
| 7 | Place only "above the anchor" | Place rules for a request: lowest blocking rule, passed-over rule, layers, pre and post | PO answers 5, 6 |
| 8 | Planner word `WIDEN` gave nothing | Planner words are `WRITE_ABOVE`, `EXTEND`, `ALREADY_ALLOWED`, `BLOCKED_ABOVE`, `CANNOT_TELL` | PO answers 5, 7 |
| 9 | Check per order | Check per firewall and per part of the request, again live before writing | PO answer 8 |
| 10 | Job ends "published" | A request has its own states and closes only after install and an "allowed" check | PO answers 8, 9 |
| 11 | A refused operation takes back its whole order | The unit is one rule with its objects; other units and other firewalls go on; the request stays open | Brief 4, with answer 8 |
| 12 | Batch limit 500 rules | Add and extend jobs: 100 changes per publish; disable and delete keep 500 rules | Check Point recommendation (documented) |
| 13 | Clock of a time object `UNKNOWN` | The firewall's time zone, both vendors; the end stops new connections only | documented |
| 14 | "May a rule hold two time objects" `UNKNOWN` | Check Point: yes, each works alone (OR); still refused, because it would widen | documented |
| 15 | Palo Alto name resolution: fixed order | The precedence setting is read first and can reverse the order | documented |
| 16 | Labels not designed | Labels are words in the comment for both vendors; Palo Alto tags optional, read only | Check Point rules may have no tags |
| 17 | Cards on the "Plan" tab | Tabs are `Policy Insights` and `Rule improvements`; cards go on the second | PO answer 10 |
| 18 | Fifteen steps, screen at step 14 | Read-only confirmation page after step 6; first test rule after step 15 | Brief 4 |
| 19 | No word on other products | Borrowed ideas named with product; their known faults become tests | Brief 3 |
| 20 | No place for a later AI layer | One more caller of the same form; always approved by a person | Brief 6 |

## 1. Architecture

### 1.1 Decision (kept)

The rule change job becomes the engine. No second engine and no new job type.

- A job holds an ordered list of typed operations. `DISABLE`, `ENABLE`, `DELETE` and `CREATE` become operation kinds with unchanged handlers.
- Job types stay `rule_change_pan` and `rule_change_cp`. The program stays `ui2-change`; the fence test stays. No install or push request exists in it.
- The FROZEN contract grows by a version 2 that supersedes it. Sections 2 to 6, 8 and 9 are carried word for word; scope and request rows grow.
- Strongest argument against: the disable and delete path has not yet touched a real manager, and new code goes beside it. I keep the choice: a second engine needs a second lock, ledger and restart rule, and "one job per manager" holds only with one queue.

### 1.2 Parts

| Part | Knows | Where | State |
|---|---|---|---|
| Order form (`EditOrder`, `EditOperation`, `CellTerm`, `Place`) | the closed words of section 2 | platform-core `platform/policyedit` | new |
| Formats (`NameFormats`, `FormatRenderer`) | placeholders, defaults, limits, label lists | platform-core; stored by `RuleChangeSettingsRepository` | new |
| Set proof (`Containment`) | sets of addresses and ports, negation | platform-core `policy` | moved from `RuleTighteningValidator` |
| Rulebase verdict (`RulebaseVerdict`) | which rule first matches each part of a set, per layer; no map | platform-core `policy`; grown from the pure part of `HopPolicyEvaluator` and `RulePlacement` | extended |
| Compiler (`EditCompiler`) | order plus stored policy gives a plan and an object forecast | service `service/change` | new |
| Intake and check (`EditOrderService`, `RuleChangeCheck`) | who may prepare, switches, digest, limits | service `service/change` | extended |
| Request intake (`RequestIntake`, `ApprovalProof`, `AutoRunLimits`) | the request system's approval and the limits of section 8 | service `service/change` | new, later |
| Planner (`AccessRequestPlanner`) | the map and the paths | service `pathanalysis` | new, later |
| Collector (`EditOrderCollector`) | which approved orders share a job | service `service/change` | new, later |
| Run frame (`RuleChangeRun`, `ChangeLedger`, `RuleCopies`, `RuleChangeClaimLoop`, `SettingsSwitches`) | ledger first, copy first, never twice, restart | worker-change | reused as it is |
| Drivers and object resolvers (`CpRunDriver`, `PanRunDriver`, `CpObjects`, `PanObjects`) | the vendor's requests | worker-change | extended, new |
| Reference dates (`RuleReferenceDates`) | the date a rule last really changed | service `policy` | extended (section 4.3) |

### 1.3 What runs where

- `ui2-change` runs only a claimed job: sign-in, live reads, live object resolution, writes, proofs, commit or publish. It takes no order and never sees the map.
- It does use `RulebaseVerdict` on the live rulebase. Rule matching is policy logic, not map logic.
- The service does intake, planning, compiling, the stored-data check, approval or the limit check, collection and the follow-up. It never writes to a manager.

### 1.4 Path from a proposal to a proven rule

1. A caller sends an order. The service validates it against the closed form.
2. `EditCompiler` resolves it on the stored policy: objects found or new, names, comments, places, proofs.
3. The confirmation page shows the plan. A `security_admin` approves it, or section 8 lets it run.
4. `ui2-change` claims the job and checks switches, pin and lock or session.
5. It reads the whole rulebase live. A changed anchor skips its unit. For basis `REQUEST` the missing parts and the place are computed again live.
6. Copies are stored. Objects are resolved live, with a ledger row before each creation.
7. Each operation runs, with a ledger row before each request.
8. The rulebase is read again and the proofs of section 6 run on live data. A difference stops the job before commit or publish.
9. Commit or publish of our own changes only, then the proof read.

### 1.5 Load and collection

- Fixed cost per job: sign-in, two or three whole-rulebase reads, commit or publish. Real times are `UNKNOWN` until measured.
- 150 orders in a day as 150 jobs do not fit. Collected by manager and target, they are a handful of jobs.
- **Budget per publish or commit.** Check Point recommends 100 changes or fewer in one session (documented; more than 500 is possible).
  - A new rule with objects is several changes. The engine counts every creation, add, set and move as one change.
  - Default for jobs that add or extend: 100 changes. A job closes at the budget, at a set waiting time, or on "Run now".
  - Disable and delete jobs keep the Product Owner's 500 rules. Both numbers are settings.
  - Whether the manager counts a change as the engine does is `UNKNOWN`. Publish time is measured at 10, 50 and 100.
  - Panorama documents no number. It gets the same default until measured.
- Every operation row carries its order id. The order carries requester, request number, caller and approval reference.
- Two orders that touch the same rule are never in one job.
- Real limits, in order: commit or publish time and what it locks; `UNCLEAR`, which blocks the whole manager; the business-hours confirmation; install, which is not ours.

### 1.6 One refused rule, and a request across several firewalls

Version 1 took back the whole order when one operation was refused. Against answer 8 that is wrong in both directions.

- **The unit is one rule with its objects and its comment.** A refused unit is taken back alone and proven by a read. Other units of the order go on, until the "failed in a row" limit. The order ends `PARTLY_DONE` and names the unit.
- A take back that cannot be proven stops the job before commit or publish, as today.
- A unit that depends on another says so. The label on a narrowed rule is written only when at least one new rule above it is proven.
- **A request is several orders**, one per manager and policy. There is no publish across managers, so there is no "all or nothing" at run time.
- All-or-nothing is done at plan time instead. Every firewall of the path is compiled and checked on stored data before any job starts. One `BLOCKED_ABOVE` or `CANNOT_TELL` holds the whole request for a person, and nothing is written.
- If an order still fails after others were published, the published rules stay. Taking them back is a delete, and a delete needs a person.
- The request shows `PARTLY_WRITTEN` with the firewalls named. The person chooses "try the missing part again" or "take back this request".
- A half-written access carries no end-to-end traffic and opens only what was approved. It is never reported as finished.

## 2. The order form

An order has: manager, target, `basis`, `origin` and operations. The browser sends ids from stored data, ticks, a request number checked by a pattern, an optional end date and an optional group name checked by a pattern. It sends no command and no comment text.

| Field | Values |
|---|---|
| `basis` | `NARROWING`, `REQUEST`, `MAINTENANCE` (disable, enable, delete, restore) |
| `origin` | caller, order id, request number, requester, approval reference, proposal reference |
| `Place` | above a rule (UID and content digest), or bottom of a named layer or rulebase; never a number |
| `placeProof` | `NARROWS_ANCHOR`, `PLANNER_PROVEN`, `PERSON_CHOSEN`, with a reference |

| Operation | Fields | State |
|---|---|---|
| `ADD_RULE` | place; anchor (for narrowing); source, destination, service; negated flags; end; zones and target (Palo Alto, basis `REQUEST`) | kept |
| `EXTEND_RULE` | rule UID and digest; one cell; the terms to add | new |
| `DISABLE_RULE`, `ENABLE_RULE`, `DELETE_RULE`, `RESTORE_RULE` | as today | unchanged |
| `SET_COMMENT` | rule; kind: `REQUEST_NUMBER` or `LABEL(key)` | changed |
| `SET_END` | rule; end | kept |
| `MOVE_RULE` | rule; place | kept |

Cell terms are unchanged: `SAME`, `KEEP(uid)`, `OBJECT(uid)`, `ADDRESS`, `NETWORK`, `RANGE`, `PORT`, `GROUP`. Objects are never an operation of a caller.

**Run order in a job:** time objects; hosts, networks, ranges, services; groups; `ADD_RULE`; `EXTEND_RULE`; `SET_END`; `SET_COMMENT`; `MOVE_RULE`; `ENABLE_RULE`; `DISABLE_RULE`; `RESTORE_RULE`; `DELETE_RULE`.

**Refused together:** an add above a rule and a disable or delete of that rule; an extend and any other change of the same rule except its comment; a delete inside its 7 days.

| Caller | How it fills the form |
|---|---|
| Narrowing result | the server recomputes the proposal; each ticked rule is an `ADD_RULE` above the analysed rule; one `SET_COMMENT LABEL` on the analysed rule; the OCO number typed on the page |
| Cleanup run, `Rule improvements` list, rule change screen | as version 1 |
| Request system | through the planner only; basis `REQUEST`; the approval reference of section 8 |
| Request screen (later) | through the planner; approved by a person |
| AI layer (later) | section 12 |

## 3. A request: check, extend or add, place

### 3.1 The planner's answer per firewall and per part

The planner measures the path and names the firewalls. On each it asks `RulebaseVerdict` what the stored policy does with every part of the request. A part is one combination of source term, destination term and service term. Parts with the same answer are merged again.

| Answer for a part | What goes to the engine |
|---|---|
| `ALREADY_ALLOWED` | nothing; the rule is named |
| `EXTEND` | an `EXTEND_RULE` |
| `WRITE_ABOVE` | an `ADD_RULE` with its place |
| `BLOCKED_ABOVE` | nothing; this request stops, the rule is named, a person is asked; other requests go on |
| `CANNOT_TELL` | nothing; the reason in words; the request waits for a person |

- A request with two ports, one open, writes only the other.
- A source and destination pair with no path is `CANNOT_TELL`. It is never dropped silently and never closed as "already works".
- "Not proven" is defined as in version 1: verdict `UNKNOWN` or `PARTIAL`, inferred ingress, truncated ECMP, stale policy, asymmetric return, or a Check Point hop whose implied rules and anti-spoofing are not evaluated.
- `ui2-change` computes the same answer again on the live rulebase right before writing.
  - Less to write: it writes less.
  - More to write, or another place: `PLAN_CHANGED`, and the order goes back to the planner.

### 3.2 Which rule counts as existing access

A rule counts when it is enabled, accepts, and first-matches the part in its layer. It does not count when:
- it carries a label of list (b), "does not count as existing access";
- it has an end date earlier than the request's end, or the request has no end;
- a condition on it cannot be resolved (application, user, content, VPN); then the part is `CANNOT_TELL`;
- Palo Alto: its target does not include this firewall.

### 3.3 The two label lists

Both lists are settings, selectable per installation. A label is one of:

| Kind | Check Point | Palo Alto |
|---|---|---|
| Word in the comment (whole word, exact case) | yes | yes (description) |
| Tag on the rule | no: tags on access rules are `UNKNOWN`, with a hint against | yes, read only |
| Pattern of the rule name | yes | yes |

- List (a), "do not extend this rule": the rule still counts as existing access, and nothing is added to it.
- List (b), "does not count as existing access": the rule is passed over, and a new rule is written above it.
- The label the engine writes at narrowing is in list (b) by default. This is the Product Owner's example: a rule planned for narrowing must not swallow a new request.
- The engine writes labels only as comment words, for both vendors.
- A short label such as `x` would match ordinary words. The settings page warns when a label is shorter than four characters.
- The nearest thing in other products is Tufin's "Legacy" mark, which is an attribute in Tufin's own database. Ours lives on the manager, so a person can also set it there.

### 3.4 Extend or add

Default for basis `REQUEST`: extend when a rule qualifies, else add. The switch "always a new rule" exists per installation and per order.

**What an extension opens.** A rule accepts source S, destination D, service V. Adding a member x to S opens x with all of D and all of V, not only the requested flow. The proof is therefore:

> opened = (added members) x (the other two cells as they are live). The extension is allowed only when opened is contained in the request.

- That holds exactly when the other two cells are contained in the request's cells. The usual case is that they are equal.
- Only one cell may differ. If two cells lack a value, adding both gives old sources the new port and the new source the old ports. That is refused, and a new rule is written.
- The surplus (opened minus request) must be empty. Decision 6 asks whether a surplus may ever be accepted by a person.

**Refused for extension** (a new rule is written instead):
- the rule is in list (a) or (b), is disabled or is not an accept rule;
- the cell is negated or is Any;
- the request has an end date, or the rule has one;
- the rule has a VPN, content, application, user or URL condition, or opens an inline layer;
- Palo Alto: the rule is not in the job's device group, its zones differ from the path's zones, or its target does not include the firewall;
- the cell after the extension would pass a size limit from the settings.

Further rules:
- The member is added to the rule's cell, never into a group. A group is shared with other rules.
- Among several qualifying rules the topmost is taken and shown.
- The request number goes to the end of the rule's comment after one space.
- An extended rule is really changed. It rightly enters the 60 days of waiting.

### 3.5 Place of a new rule for a request

Let M be the rules of a layer that match any part of what is still missing, in order.

| Case | Place |
|---|---|
| The first of M is an accept rule passed over by list (b) or by its end date | directly above it. Otherwise the new rule never gets a hit and the later narrowing cuts the request off |
| M holds exactly one blocking rule and it is the last of M | directly above it. This is "above the lowest blocking rule" |
| M holds a blocking rule that is not the lowest one | `BLOCKED_ABOVE`: stop, name the rule, ask (answer 7) |
| M is empty (implicit cleanup, or Palo Alto default rules) | bottom of the layer, or bottom of the device group's rulebase from the settings |
| A wider accept rule above covers the whole part | `ALREADY_ALLOWED`, nothing written; if it is in list (b), above it |
| A wider accept rule above covers some parts | those parts are allowed; the rest goes above the lowest blocking rule |

How the lowest blocking rule is found: `RulebaseVerdict` walks the layer top down and collects every enabled drop, reject or deny rule that matches a missing part. The lowest is the last one collected. It is found by matching, never by name or section title.

**Check Point layers.**
- Ordered layers: the flow must be accepted in each. The planner gives one place per layer that does not accept it.
- A layer that is not a plain firewall access layer is `CANNOT_TELL`.
- Inline layer: when the parent rule matches the whole part, the place is inside the inline layer, by the same table.
- A parent that matches only some of the part is `CANNOT_TELL`.
- An inline layer used by more than one parent rule or policy is never written by itself: a person is asked. Tufin leaves shared inline layers alone by default for the same reason.

**Panorama.**
- The order of evaluation is: pre rules from Shared down to the device group, local rules of the firewall, post rules from the device group up to Shared, default rules.
- The engine writes only in the job's device group.
- Blocking rule in the group's pre or post rulebase: above it, in that rulebase.
- Blocking rule in an ancestor's or Shared pre rulebase: `BLOCKED_ABOVE`. It stands above everything the engine may write.
- Blocking rule in a post rulebase higher up, or a default rule: bottom of the group's pre rulebase by default. Pre or post is a setting.
- Blocking rule among the firewall's local rules: `CANNOT_TELL`. Panorama cannot place a rule there.
- Zones are never Any. They come from the path. Target defaults to the path's firewalls in that group. The XML of both is `UNKNOWN`.

## 4. Formats, comments and labels

### 4.1 Defaults (answers 1 and 2)

| Format | Default | Note |
|---|---|---|
| Comment of a new rule | `{request}` | the number alone |
| Added to an existing rule (extend) | `{old} {request}` | one space after the end of the old text |
| Label on the narrowed rule | `{old} {label}` | label text is a setting; default list (b) |
| Rule name | `OCO-{ruleUidStart}` with `-{n}`; for a request `{request}-{n}` | kept from version 1; changeable |
| Host | `H_{address}` | |
| Network | `N_{network}s{mask}` | example `N_192.0.2.0s24` |
| Service | `TCP{port}`, `UDP{port}`; a range as `TCP{port}-{portEnd}` | udp and range are my additions |
| Time object or schedule | `T-{yyyymmdd}` | 10 characters |
| Address range | `R_{address}-{addressEnd}` | my addition |
| Group | typed by a person on the confirmation page, checked by a pattern; if empty `G_{request}_{n}` | the scripts' names were chosen by hand |

Rules:
- An empty old comment gets no leading space. Check Point is reported to refuse leading or trailing whitespace (excerpt; to be confirmed).
- The same number or label is never written twice into one comment.
- Old text is never cut and a name is never cut. What does not fit is refused and named.
- The request number comes with the order from the request system. For narrowing it is typed on the page ("OCO number").
- `{person}` stays off.
- A change of the formats or the label lists ends open approvals, because the digest covers the settings.

### 4.2 Limits and characters

| Fact | Certainty | Effect |
|---|---|---|
| Check Point object names refuse space and a list of signs; period, underscore and hyphen are not in the list; reserved words exist and the list is partial | documented | the defaults pass; the renderer carries the list; a refused name is refused, not changed |
| Palo Alto address and service names: 63 characters; letters, numbers, space, hyphen, underscore | documented | `H_192.0.2.10` holds periods, which the page does not list |
| Palo Alto schedule name: 31 characters | documented | `T-{yyyymmdd}` fits |
| Check Point time object name: 11 characters | hint | `T-{yyyymmdd}` fits; confirm |
| Check Point object name: 100 characters; Palo Alto rule name 63 and description 1024 | excerpt | entered as settings; confirm |
| Check Point rule name and comment maximum | `UNKNOWN` | measured on a test rule before the switch is on |

**The period on Palo Alto.** Before it is relied on, one test object `H_192.0.2.10` is created in the test device group, committed and read back. If it is refused, the fallback is a per-vendor map of the period to a hyphen (`H_192-0-2-10`, `N_192-0-2-0s24`). The format page shows both results. A literal address in the rule without an object is a second fallback; it is only an excerpt and stays `UNKNOWN`.

### 4.3 A comment-only change is not a rule change

A label or number written into a comment moves the manager's last-modified date. Without care the narrowed rule would wait 60 days in `Rule improvements` (`WAIT / CHANGED_RECENTLY`), and the same date feeds the 180-day view of Policy Insights.

- At the proof read of a `SET_COMMENT`, the engine records three things:
  - the rule;
  - the manager's modified value before and after;
  - the digest of the rule's content without the comment.
- `RuleReferenceDates` is the one place both lists read. Its rule: if the stored modified value equals the recorded "after" value, and the content digest without comment equals the recorded one, the date used is the recorded "before" value.
- Any later change by anyone gives another value, and the normal rule applies.
- The values are compared as opaque text.
- An `EXTEND_RULE` is not a comment-only change and gets no such record.
- To be measured on a test rule per vendor: whether a comment change resets the hit count or the last-hit date. If it does, the label cannot be written on that vendor until solved.

## 5. From a value to an object

Version 1 section 3 stands. Changes:

**Check Point.**
- A warning can only be passed over with `ignore-warnings`, which passes all of them (module fact; no selector per warning found).
  - So the same-address warning is never passed by itself. The unit stops and a person decides.
  - A passed warning needs approval line N6, and the read back afterwards must show nothing but the wanted object.
- Global objects are visible read-only in a local domain (documented). They are reused and never created or changed.
- The properties of a service that must equal a new service are named in the module pages (match-for-any, session timeout, source port, protocol and others). Their defaults are `UNKNOWN`. The engine reads an existing object back and compares.

**Palo Alto.**
- By default the object of the lower device group wins over ancestors and Shared (documented).
- The setting "Objects defined in ancestors will take higher precedence" reverses this (documented).
  - The engine reads it before any name is resolved and uses that order. Its path is `UNKNOWN` (line N18).
  - A change of the setting between plan and run is `PLAN_CHANGED`.
- A wanted name that exists anywhere in the group's line or in Shared with another value is refused, under either setting.
- A firewall-local object with the same name fails the later push (documented). The engine cannot see it; the page says so.
- A member is added to a static group with `set` (documented). The engine still never changes a group it did not create.

**Both.** No group is created for a request by default. Members are listed in the cell up to a limit; above it the unit waits for a person.

## 6. Proof before publish or commit

The same code runs in the service on stored data and in `ui2-change` on the live read. The live one decides.

| Basis | Question | What is computed |
|---|---|---|
| `NARROWING` | no new rule opens more than the old rule | each cell is a subset of the anchor's cell; other columns equal; same action (version 1) |
| `REQUEST`, add | the new rule opens nothing but the request | each cell of the new rule, resolved from the objects read back, is a subset of the request's cell |
| `REQUEST`, extend | the extension opens nothing but the request | added members x the other two live cells is contained in the request; exactly one cell changed |
| `REQUEST` | the request is now allowed in this policy | `RulebaseVerdict` on the rulebase after the write: every part first-matches a new rule, the extended rule or the named existing rule |
| `REQUEST` | the new rule is not dead | no part of it first-matches a rule above it |
| all | the order is right | the rulebase after equals the rulebase before plus the new rules at their places |
| all | nothing else changed | every other rule equal by `RuleComparison`; created objects equal the forecast |
| all | only our changes go out | Check Point: only our session is published. Panorama: partial commit by our own administrator account (documented form) |

- A cell that cannot be resolved is `CANNOT_BE_PROVEN`, and the unit is refused.
- **Other administrators on Panorama.** A device group commit must include all administrators who changed rules in that rulebase (excerpt). When another administrator has pending changes there, the job stops before commit, gives their number and waits. It never commits them.
- The by-device-group XML and whether new objects travel with the partial commit are `UNKNOWN`. Both are tests.

## 7. End dates

- Both vendors use the firewall's own time zone for a time object or schedule (documented). The page says "ends at the end of this day, in the time zone of the firewall" and converts nothing.
- The end stops new connections only. Connections that run at that moment continue (Check Point documented; Palo Alto excerpt). The confirmation page, the mail and the card say this in one sentence.
- A request with an end always gets its own rule and is never an extension.
- `SET_END` on a rule that already has a time object is refused. Check Point allows several, each working alone, so a second would widen.
- Palo Alto schedules are daily, weekly or non-recurring with start and end (documented). The engine uses non-recurring from the day of writing. The XML date string is `UNKNOWN`.

**When the end comes (answer 3).** A daily check on stored policies:
- 30 and 7 days before (settings) and on the day itself, one mail goes to the requester and the security administrators.
- On the day a prepared `DISABLE_RULE` order appears on the card "Rules that end" and waits for approval. Nothing is disabled by itself.
- The person approves the disable, or extends through a new request, or dismisses with a reason.
- The delete follows the existing 7-day rule.
- Check Point is reported to leave a rule out of install two days after all its time objects ended (excerpt). To be confirmed. It is one more reason to disable in time.

## 8. Orders that run without a second approval

**Not given.** This needs its own ratified decision, called here "Request orders without a second approval", and an amendment of the network action taxonomy in `AGENTS.md`. Until then every order waits for a `security_admin`. Narrowing, disable, enable, delete and restore started by a person keep their approval always.

### 8.1 How Overwatch knows the approval is real and belongs to this content

- The request is turned into a canonical text: request number, version, sources, destinations, services, end, requester, approvers, time of approval. Its digest is the content digest.
- **Proof A, signature.** The request system signs the digest. Overwatch holds only the public key, entered by a `security_admin`. A stolen Overwatch database cannot forge an approval.
- **Proof B, asking back.** The service reads the request from the request system with a read-only account and compares state "approved" and content.
- Whether the request system can do A or B is `UNKNOWN` (decision 4).
- The proof is checked at intake and again right before the job is released. `ui2-change` checks the signature itself; it needs no network for that.
- Same number and digest twice is the same order. Same number with another digest is `CONTENT_CHANGED` and waits for a person.
- The plan is derived from the content. An approval never covers a plan the limits refuse.
- The intake account is a machine identity with one right: hand in orders of basis `REQUEST`.

### 8.2 Limits; outside them the order waits for a person

All are settings of `security_admin`, with a reason, covered by the digest. The numbers are proposals.

| Limit | Proposed default |
|---|---|
| Kinds of operation | `ADD_RULE`, `EXTEND_RULE`, and `SET_COMMENT` with them; nothing else |
| Any | never, in any cell or zone |
| Size of source and of destination | no network wider than /24; at most 20 terms per cell |
| Ports | at most 10 per request; no range wider than 100 ports |
| Risky ports | a list (remote administration, file sharing, databases, unencrypted protocols); a hit waits |
| Protected places | networks, zones, rules and sections named by `security_admin` (management networks, the managers, Overwatch itself) |
| Path | proven on every hop; no `CANNOT_TELL`, no `BLOCKED_ABOVE` |
| Extension | surplus empty |
| Objects | no warning passed over; at most 10 new objects per order |
| Volume | 5 rules per request and firewall; 50 rules per manager and day; 20 per requester and day |
| Hours | decision 5 |

### 8.3 Stop button and record

- One switch "Orders without a second approval", beside the vendor switches. Off: orders are still taken in and wait for a person.
- The switch turns itself off after any proof failure, any `UNCLEAR`, or three failed orders in a row.
- For every such order the record holds: the proof used and its result, each limit with the value it was checked against, and the words "ran without a second approval". It is in the ledger, on the order and on the rule change screen.
- One mail a day to the security administrators: what ran by itself, what fell out and why.

## 9. Screens

Nothing existing is renamed, moved or removed. The tabs are `Policy Insights` (first) and `Rule improvements` beside it.

| Addition | Where | Problem it solves |
|---|---|---|
| Button `Write these rules…` | narrowing result, beside `Send to approval` | ticked rules leave the product as CSV today |
| Confirmation page | opened from Policy; the preview is read-only and belongs to Policy; the approve button belongs to `change` | one place that shows what will be written; visible before `change` is installed |
| Field `OCO number` | confirmation page | answer 1 |
| Settings page "Policy editing formats" with the two label lists | beside the rule change settings | names, comments and labels were script code |
| Column "order and kind" | rule change screen | a job can hold several kinds |
| Cards "Narrowed rules to follow up" and "Rules that end" | `Rule improvements` | follow-up and answer 3 |
| List "Requests" with per-firewall state | `change` module, later | answer 8: one request, several firewalls |

**Confirmation page.** As version 1, with these changes:
- A line per unit says "new rule" or "added to rule `<name>`: opens exactly …".
- The sentence is: "The rules are committed or published, not installed. Installation is done by a person." With an end date, the sentence of section 7 is added.
- Fields: `OCO number` (required), `Ends on`, `Group name` (only when a group is new), `Credential`, the business-hours confirmation, `Type the number of rules`.
- Click 2 is `Write N rules` for a `security_admin`, or `Send for approval` for an `operation_admin`.

## 10. After the writing

**States of a request:** `PLANNED`, `WAITING_FOR_PERSON`, `WRITING`, `PARTLY_WRITTEN`, `WRITTEN` (committed or published everywhere), `INSTALLED`, `ALLOWED` (finished), `TAKEN_BACK`.

- `WRITTEN` is not finished. The answer to the request system says "written, waiting for installation".
- `INSTALLED`: the live P1 install status shows, for every firewall of the path, an install after our commit or publish.
- `ALLOWED`: after the next collection the planner runs the path check again on the installed policy, and every part answers allowed on every firewall. Only then is the request closed.
- A firewall that does not pass keeps the request open and is named.
- **Hand-over point to the later install engine.** A finished job leaves one record "changes waiting for installation": policy, firewalls, job, orders, time of commit or publish. The install design's section 3 reads exactly that. Nothing of the install engine is built here.
- For narrowing, the card "Narrowed rules to follow up" and the disable through the existing job stay as in version 1.
- **Take back.** `Take back this order` or `this request` builds delete jobs for the rules it created, found by recorded UID or UUID and compared. An extension is taken back by removing the added member, with the same proof in reverse. Labels are restored from the copy. Objects stay and are listed. All of it needs approval.

## 11. From the research

| Idea | Who does it | What we take | What we leave out on purpose |
|---|---|---|---|
| Extend by default, or always new, per workflow and per request | Tufin, AlgoSec, FireMon | the same switch | their match rule is not published; ours is the proof of 3.4 |
| A mark that makes a rule count as shadowed | Tufin "Legacy" | list (b) | a mark only in the tool's database; ours is on the manager |
| Never below a blocking rule without a word | AlgoSec `SetBelowBlockingRule` | stop and ask | the option to place below anyway |
| Section anchors (stealth) | Tufin, AlgoSec | protected rules and sections in the limits | placing by section title |
| Bottom when nothing interferes; above the too-broad rule | FireMon | 3.5 | "bottom" as the general default |
| One prefilled existing object | AlgoSec | choice among equals, shown | a typed object name, except the group |
| Ticket id in the comment in a parseable format | all three | the number alone, checked by pattern | owner and reason text in the comment |
| Several tickets in one commit | Tufin queue and windows | collector, budget of changes | committing all saved changes of everybody |
| Commit only own changes | AlgoSec "User", FireMon | own session, own administrator | "all" as an option |
| Verify per firewall, block the ticket until verified | Tufin Verifier | `INSTALLED` then `ALLOWED` | closing on a rule match alone |
| Expiry: notice, a human acts | Tufin, AlgoSec, FireMon | answer 3 | recertification campaigns |
| A plan goes stale with the policy revision | Tufin | live recompute, `PLAN_CHANGED` | |
| Show a partly allowed request | AlgoSec | per part | |

Not found in any product: how one failed rule in a batch is treated, and lock handling. Section 1.6 is our own answer and has no reference.

**Complaints that would hit this design too:**
- A request with no path. Tufin drops it silently by default; here it is `CANNOT_TELL`. The price is that an incomplete map means many requests wait for a person.
- A plan that splits rules differently from a person fails validation (AlgoSec). Here a rule changed by hand after writing makes the `ALLOWED` check name the difference; it does not fail silently.
- Layers. AlgoSec switches automation off with layers; here non-firewall layers and shared inline layers fall to a person.
- Automation that cannot set tag, log profile or schedule (FireMon). Here the schedule is set; log profile and tags are taken over from nothing for a request, so a new rule may lack the installation's log profile. A default per device group is needed before basis `REQUEST` goes live.

**Tufin's documented faults as our tests:**

| Fault | Test |
|---|---|
| Duplicate rules on Check Point | the same order twice writes nothing; a second request for an open flow gives `ALREADY_ALLOWED` |
| New rule below the cleanup rule | after the write every part first-matches the new rule |
| Commit took everybody's pending changes | a foreign pending change stops the job before commit |
| Commit installed a policy nobody meant | the fence test: no install or push request in the program |
| Rule names too long | the renderer refuses, never cuts |
| A step failed because the first device group was already done | "already there, same content" is `PROVEN` |

## 12. The place of artificial intelligence

The engine and the analysis have none. A later layer is one more caller. It hands in the same closed form as a proposal that a person approves. The form needs for it:
- `origin.caller = AI_PROPOSAL`;
- `origin.proposalRef`, an opaque id that leads to the proposal and its reasons, which stay in Overwatch.

Nothing more. Two rules follow from the caller word: such an order never runs under section 8, and no text of the layer reaches a comment or a name.

## 13. Failures (changes against version 1; its other rows stand)

| Failure | How it is noticed | What the person sees |
|---|---|---|
| A blocking rule above cuts the request | `RulebaseVerdict`, stored and live | "Stopped: rule `<name>` blocks this access"; other requests go on |
| The extension would open more than the request | proof of 3.4 | "Not added to rule `<name>`: it would also open …"; a new rule is planned |
| The rule carries a label | label lists | "Passed over: label `<label>`"; the new rule stands above it |
| The new rule would never be hit | "not dead" proof | job stops before commit or publish |
| Approval not proven, or content changed | section 8.1 | "Waits for a person: approval could not be proven" |
| An order outside the limits | section 8.2 | the limit named with the value |
| One firewall of a path failed | request state | `PARTLY_WRITTEN`, firewalls named, two buttons |
| Not installed | P1 status | "Written, waiting for installation since `<time>`" |
| Installed but not allowed | path check after install | "Not finished: `<firewall>` still does not allow …" |
| Foreign pending changes on Panorama | before commit | "Other administrators have N pending changes in this rulebase" |
| Precedence setting changed | read before resolving | `PLAN_CHANGED` |
| Period in a Palo Alto name refused | test before the switch; renderer after | the fallback names on the format page |
| Same-address warning | the manager's answer | the unit waits for a person; never passed by itself |
| Comment does not fit | renderer | the label or number is not written and is named; a disable still runs |

## 14. New requests for approval

None is approved. Rows N1 to N17 of version 1 stand. What the vendor facts add:

| # | Now known | Certainty | Still `UNKNOWN` |
|---|---|---|---|
| N1 | `show-objects` with `type`, `filter`, `ip-only`; one type per call; 50 per page, up to 500 | module, hint | whether `ip-only` is exact: the engine compares the returned address itself |
| N2-N5 | fields of add-host, add-address-range, add-service-tcp and -udp, add-group, add-time | module | add-network fields; service defaults |
| N6 | `ignore-warnings` passes every warning | module | a selector for one warning |
| N7 | position above or below a rule by UID, top, bottom; `layer` required | module | |
| N8-N10 | | | parameter names of `set-access-rule` for comment, time and position |
| N11 | `where-used` exists | module | refusal of a delete in use |
| N12, N13 | static group member form | documented | xpaths of address, group, service, schedule |
| N14, N16 | `set` creates; `move` with `where` and `dst` | documented | UUID timing through the API |
| N15 | | | XML of description and schedule on a rule |

New rows:

| # | Vendor | Request | Why | What it can break |
|---|---|---|---|---|
| N18 | Panorama | read the precedence setting | resolve names correctly | nothing; a read |
| N19 | Check Point | `set-access-rule` adding one member to one cell (`source.add` form; hint only) | `EXTEND_RULE` | opens the product with the other cells if the proof is wrong |
| N20 | Panorama | `set` of one member into one cell of a rule (merging is documented for groups only) | `EXTEND_RULE` | the same; a replaced cell if `set` does not merge |
| N21 | Both | removal of that member | take back of an extension | removes a member someone else relies on |
| N22 | Panorama | read pending changes of other administrators in the rulebase | never commit foreign work | nothing; a read |
| N23 | Panorama | zones and target on a composed rule | rules for a request | a rule on firewalls or zones not meant |

Official documentation needed before any freeze: the Check Point Management API reference for every Check Point row (it could not be read), and the Panorama API browser or `debug cli on` on a real system for every xpath.

## 15. Steps

**First version:** Check Point, narrowing, one order per job, `ADD_RULE` with hosts, networks and services, the OCO number in the comment of the new rules.

| # | Step | Its test |
|---|---|---|
| 1 | Order form records with validation | every unknown word or combination is refused |
| 2 | Formats, renderer, the Product Owner's defaults, label lists as data | the defaults give `H_…`, `N_…s24`, `TCP443`, `T-20270630`; too long is refused |
| 3 | `Containment` moved to platform-core, with negation | existing validator tests unchanged; new cases |
| 4 | `EditCompiler` on a stored policy | fixtures: found, new, several equals, taken name |
| 5 | Service route: recompute the proposal, return the plan, store nothing | a wrong digest is refused; no value taken from the browser |
| 6 | Button and confirmation page, read-only | frontend tests, render harness, privacy gate |
| 7 | Formats settings page with preview | a refused format cannot be saved |
| 8 | Migration: operation rows and order on the job | old jobs read unchanged |
| 9 | Digest and approval over operations | any change ends the approval; old digests unchanged |
| 10 | Simulator: object reads and creations, warning, add above a UID | `CheckPointSimulatorTest` |
| 11 | `CpObjects` | each branch; a lost answer settled by lookup |
| 12 | `CpRunDriver` handler for `ADD_RULE`, unit take back | written above the anchor; same order twice writes nothing |
| 13 | Whole-rulebase and containment proof before publish | a foreign change, a wrong place and a wider rule each stop |
| 14 | Request lines and gate rows for approved lines only | the pattern of `RuleChangeRequestsHaveNoGateRowTest` |
| 15 | Crash at every ledger row | the existing crash test, extended |

- **After step 6** the Product Owner can open the confirmation page on real stored data, through the masked view. He sees every rule, every found or new object and every name; the write button is grey. Nothing is written, and `ui2-change` need not be installed.
- **After step 15** the first test rule can be written. Before that the contract amendment must be frozen, the lines approved and the limits entered. The way of version 1 stands: one hand-made rule that matches no traffic, three rules above it, the same order again, take back.

Steps after it, each the same size, in this order:
1. Label on the narrowed rule, and the `RuleReferenceDates` record of 4.3.
2. End date, the mails and the card "Rules that end".
3. The follow-up card.
4. Take back.
5. Palo Alto: the period test, the precedence read, objects, add and move, partial commit proof.
6. `RulebaseVerdict` on sets.
7. `EXTEND_RULE` with its proof, in the simulator.
8. Place rules of 3.5.
9. The planner.
10. The request list and its states.
11. The hand-over record for install.
12. The collector and the budget.
13. Request intake with approval proof.
14. Limits and the stop switch. This is switched on only after the decision of section 8 is ratified.

## 16. What I would refuse or do differently

Kept from version 1: no name as proof; no clone matched by content; no place from an unproven path; no objects in Shared or the global domain; no general "edit any column"; no second writing program; no install; one vendor first.

Changed or new:
- **Widening** is no longer refused. It is refused whenever it opens more than the request.
- **"It will go and do it directly"** I accept only inside limits, with a proof of the approval and a switch that turns itself off. Without the ratified decision it is not built in the on state.
- **A label of one letter** I would not use. A word in a comment is matched as text.
- **Passing the same-address warning automatically** is not possible safely, because the flag passes every warning.
- **Free text in comments** stays out. The group name is the one typed text, checked by a pattern.
- **Old rules with a VPN or content condition** stay refused for narrowing, as the scripts did. This was decision 4 of version 1. I take it as settled unless the Product Owner objects.
- **Approval belongs to the order**, not to the collected job. This was decision 2 of version 1 and follows from answer 4.

## 17. Decisions for the Product Owner

**1. How the FROZEN contract grows.**
- A: a version 2 that supersedes it, old sections word for word.
- B: a second contract beside it.
- For A: one engine, one authority. Against A: frozen text is opened before its first real run.
- For B: the frozen text is untouched. Against B: two contracts for one run frame will disagree.
- Recommendation: A.

**2. May the practical proposal be written directly?**
- A: yes, exact and practical.
- B: exact only.
- For A: it is what was done by hand, and it is contained in the old rule. Against A: it opens combinations that were not observed.
- For B: nothing unobserved is opened. Against B: 32 rules instead of 13.
- Recommendation: A, with the number of unobserved combinations on the page.

**3. First vendor.**
- A: Check Point.
- B: Palo Alto.
- For A: the scripts are the reference. Against A: its API reference could not be read, so every field is indirect.
- For B: more facts are "documented". Against B: the period in names, the precedence setting and the partial commit are all untested.
- Recommendation: A.

**4. How the request system proves an approval.**
- A: signature over the content.
- B: Overwatch asks back.
- C: both.
- For A: nothing in Overwatch can forge it. Against A: the request system must be able to sign.
- For B: simple. Against B: it trusts one read account and the state at one moment.
- Recommendation: C where the request system can sign, else B with the limits tightened. I need to know which product it is.

**5. May an order without a second approval commit or publish between 08:00 and 20:00?**
- A: no, it waits for the evening.
- B: yes, inside the limits.
- For A: the business-hours confirmation keeps its meaning. Against A: a request approved in the morning is written at night.
- For B: speed. Against B: nobody confirmed the hour.
- Recommendation: A to begin. Nothing carries traffic before the installation anyway.

**6. An extension that would open more than the request.**
- A: never; a new rule is written.
- B: a person may accept the surplus on the page, with its size shown.
- For A: one clear proof. Against A: more rules beside each other.
- For B: fewer rules. Against B: the access grows beyond what was approved in the request system.
- Recommendation: A.
