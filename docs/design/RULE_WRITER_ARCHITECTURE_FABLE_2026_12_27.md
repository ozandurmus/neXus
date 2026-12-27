<!-- Fable consultation 2026-12-27T05:18:57Z, model claude-fable-5-2; unaltered output -->

# Policy editing engine: one design

## Status

`DRAFT -- DO NOT FREEZE`. This is a design proposal. It authorizes no request, no schema and no write. Every vendor statement not supported by the repository is marked `UNKNOWN`.

Read for this: the FROZEN contract and its decision record, the proof list of 2026-12-27, the practical-narrowing and rule-decisions records, `VendorDriver`, `ApprovedJobs`, `RuleChangeRequestLines`, `RuleChangeJob`, `RulePlacement`, `PathQuery`, `PathResult`, `OfflineAnalysisController`, `RuleTighteningAnalysis` and `PolicyRuleTightening.tsx`.
Not read: the four scripts (they are not in the repository), the module structure contract, the cleanup workflows design and the deployment files.

## 1. Architecture

### 1.1 Decision

The rule change job becomes the engine. There is no second engine and no new job type.

- Today a job has one `ApprovedJobs.Action` for all its rules. It becomes a job with an ordered list of typed operations.
- `DISABLE`, `ENABLE`, `DELETE` and `CREATE` become four operation kinds with unchanged handlers.
- The job types stay `rule_change_pan` and `rule_change_cp`. The program stays `ui2-change`, and the fence test stays.
- The FROZEN contract grows by one amendment (a version 2 that supersedes it). Sections 2 to 6, 8 and 9 are carried over word for word. Section 1 (scope) and section 7 (requests) get new rows.
- No new row may be used before the Product Owner approves that line, exactly as today.

Strongest argument against this choice: the disable and delete path has not yet touched a real manager. Growing its run frame now, with add, objects and moves, puts new code beside unproven code. A defect in the new part could then delay the first real disable. A separate "writer" job type would keep the proven part frozen.

I still choose one engine, for three reasons:
- A second job type needs a second lock, ledger, copy store and restart rule, and the two would drift.
- "One job per manager at a time" only holds if there is one queue.
- The risk is contained: each operation kind is its own handler behind the same frame, and the tests of the proof list stay unchanged as the regression gate.

### 1.2 Parts

| Part | Knows | Where | State |
|---|---|---|---|
| Order form (`EditOrder`, `EditOperation`, `CellTerm`, `Place`) | the closed operations and words of section 2 | platform-core, new package `platform/policyedit` | new |
| Formats (`NameFormats`, `FormatRenderer`) | placeholders, defaults, length and character rules | platform-core `platform/policyedit`; stored by `RuleChangeSettingsRepository` | new, settings extended |
| Containment proof (`Containment`) | sets of addresses and ports, negation | platform-core `policy`; the pure parts of `RuleTighteningValidator` and `RuleTighteningCells` move there | moved and extended |
| Compiler (`EditCompiler`) | order + stored policy gives a plan: operations in run order and a forecast of objects | service `service/change` | new |
| Intake and check (`EditOrderService`, `RuleChangeCheck`) | who may prepare, the switches, the approval digest | service `service/change` | extended |
| Collector (`EditOrderCollector`) | which approved orders go into one job | service `service/change` | new, later step |
| Run frame (`RuleChangeRun`, `RunFrame`, `ChangeLedger`, `RuleCopies`, `RuleChangeClaimLoop`, `RuleChangeRequestGate`, `SettingsSwitches`, `ManagerCertificateTrust`) | ledger first, copy first, never twice, restart | worker-change `rulechange/run` | reused as it is |
| Vendor drivers (`CpRunDriver`, `PanRunDriver`) | the vendor's requests | worker-change | extended by operation handlers |
| Object resolver (`CpObjects`, `PanObjects`) | find, choose, create, read back | worker-change `rulechange/cp`, `rulechange/pan` | new |
| Callers | their own screen only | service `policy`, frontend `product-modules/policy` and `change` | one button and one page added |
| Planner (`AccessRequestPlanner`) | the map and the paths | service `pathanalysis`, later | not built now |

`RuleComparison`, `RuleChangeDigest`, `RuleListResolver` and `policy_rule_index` are reused as they are.

### 1.3 Path from a proposal to a proven rule

1. The caller sends an order. The service validates it against the closed form.
2. `EditCompiler` resolves it on the stored policy. It forecasts objects (found or new), renders names and comments, and runs the containment proof on stored data.
3. The confirmation page shows that plan. A `security_admin` approves it; the digest of contract section 5 now covers the operations.
4. `ui2-change` claims the job and checks the switches, the pin and the lock or session, as today.
5. It reads the whole rulebase live and compares every anchor rule with the approval. A changed anchor is `SKIPPED`, together with its operations.
6. Copies of every touched rule are stored. Each object is resolved live, with a ledger row before each creation.
7. Each operation runs, with a ledger row before each request.
8. The whole rulebase is read again and the proofs of section 5 run on live data. A difference stops the job before commit or publish.
9. Commit or publish, then the proof read. Each operation becomes `PROVEN`.

### 1.4 Own program and growth

**What runs where.** `ui2-change` runs only the steps of a claimed, approved job: sign-in, live reads, live object resolution, writes, proofs, commit or publish. It takes no order, renders no page and never sees the map.
The service does intake, compile, the stored-data check, approval, collection and the follow-up. It never connects to a manager for a write.
The planner stays in the service because it only reads. No second writing container is needed: the limit is the manager, not our program.

**Load model.** Assume 150 orders in one day, three managers, several orders per policy.
- A job has a fixed cost: sign-in, two or three whole-rulebase reads, commit or publish, proof read.
- It has a cost per rule: a few reads, zero to a few object creations, one write, the ledger rows.
- All real times are `UNKNOWN` until measured (contract section 10 point 4).
- As 150 separate jobs, the fixed cost is paid 150 times in a row per manager. On a large policy this will not fit in a day.
- Collected by target, the same day is a handful of jobs per manager.

**The real limits, in order:**
1. People: 150 confirmation pages. This is solved by approving several orders in one list (tick, type the total number of rules).
2. Commit or publish time, and what the job blocks meanwhile. A Panorama configuration lock keeps human administrators out of that device group; a Check Point session locks what it touched.
3. `UNCLEAR` blocks the whole manager. One unclear rule stops every waiting order for that manager until a person settles it. This is the true fragility at volume, and it must stay.
4. The business-hours confirmation between 08:00 and 20:00.
5. No install and no push: a published rule carries no traffic until a person installs. The engine cannot speed that up.

**Collection.** An approval belongs to an order, not to a job.
- `EditOrderCollector` puts approved orders for the same manager and target into one job, in order of approval.
- It closes the job at the limit of 500 rules, at a set waiting time per manager, or on "Run now".
- Every operation row carries its order id. The order carries the requester, request number, caller and approver.
- Ledger rows, live events, the rule comment and the mails all lead back to the order.
- Two orders that touch the same rule, or one that deletes the anchor of another, are never put into the same job.

**One refused rule in a batch.** The unit is the order.
- A refused operation takes back the operations of its own order that were already written in this session. That is proven by a read.
- The other orders go on, until the "failed in a row" limit.
- If the take back cannot be proven, the job stops before commit or publish. Check Point discards our own session; Palo Alto waits for a person with the lock kept.
- For a narrowing order the person may choose "keep what was written". It is safe because the broad rule stays below.
- The first version has one order per job, so this case is simply today's behaviour.

### 1.5 From a request to a place (seam only)

The planner turns "source, destination, service, until when" into one order per manager and policy. Per firewall on the path it answers with one closed word:

| Planner answer | What it hands to the engine |
|---|---|
| `WRITE_ABOVE` | an `ADD_RULE` with basis `REQUEST`, the anchor UID, the anchor's content digest and the planner run id |
| `ALREADY_ALLOWED` | nothing; the rule is named to the person |
| `WIDEN` | nothing automatic; a proposal for a person (see section 11) |
| `CANNOT_TELL` | nothing; the reason in words |

The order form needs these fields from the first day so the engine never changes later:
- `basis`: `NARROWING` or `REQUEST`. The first version refuses `REQUEST` as not built.
- `Place` by rule UID and digest, never by number.
- `placeProof`: `NARROWS_ANCHOR`, `PLANNER_PROVEN` or `PERSON_CHOSEN`, with a reference.
- Cells that may be explicit values without `=`.
- `end`.
- `origin`: caller, order id, request number, requester.

The engine checks the place proof kind. It never reads the map.

A path is "not proven", and gives no automatic place, when any of these holds: the verdict is `UNKNOWN` or `PARTIAL`; the ingress is `INFERRED`; `ecmpTruncated`; a hop has `policyStale`; `RulePlacement` answers `UNKNOWN`; the return path is `ASYMMETRIC` or `INCOMPLETE`; or the hop is Check Point, where implied rules and anti-spoofing are not evaluated (`PathResult.LIMITATIONS`).

What the path engines lack for a planner:
- `PathQuery` takes one IPv4 host pair and one port. A request has networks, groups and port lists.
- The deciding rule is a map in `PathResult.Security`. The planner needs typed fields: stored policy, layer or rulebase, rule UID.
- There is no "where would an allow go". That is the first rule that denies any part of the set, per layer; with ordered and inline Check Point layers there is one place per layer.
- There is no search for a rule to widen, and no time dimension.
- There is no knowledge of where an organization wants new rules (section, zone pair).

## 2. The order form

An order has: manager, target (device group and rulebase, or domain and layer), `basis`, `origin`, and operations.
- The browser sends only ids from stored data, ticks, a request number checked by a pattern from the settings, and an optional end date.
- It sends no object name, no comment text and no command.
- For narrowing it does not even send the values. The server computes the proposal again from the file and compares the result digest, as the existing cleanup-run route does.

| Operation | Fields | Origin |
|---|---|---|
| `ADD_RULE` | place; anchor; source, destination, service (lists of cell terms); negated flags; end; index within the anchor | new |
| `DISABLE_RULE`, `ENABLE_RULE`, `DELETE_RULE`, `RESTORE_RULE` | rule UID, name, rulebase, content digest; source job for the last two | existing, unchanged |
| `SET_COMMENT` | rule; note key from the settings (for example `Review`, `Disable`); the request number comes from the order | new |
| `SET_END` | rule; end | new |
| `MOVE_RULE` | rule; place | new |

Objects are never an operation of a caller. The compiler derives them.

| Cell term | Meaning |
|---|---|
| `SAME` | the anchor's objects by UID, with its negation |
| `KEEP(uid)` | one object the anchor already has, by its UID from the stored policy (not by name) |
| `OBJECT(uid)` | an existing object of the stored policy; for the request screen later |
| `ADDRESS`, `NETWORK`, `RANGE` | IPv4 values |
| `PORT(protocol, from, to)` | tcp or udp |
| `GROUP(purpose, terms)` | a group the engine finds or creates |

A negated flag on a cell means the listed values are excluded.

**Order inside one job:** time objects; hosts, networks, ranges and services; groups; `ADD_RULE` per anchor in the listed order; `SET_END`; `SET_COMMENT`; `MOVE_RULE`; `ENABLE_RULE`; `DISABLE_RULE`; `RESTORE_RULE`; `DELETE_RULE`.

**Refused together in one job:**
- `ADD_RULE` above a rule and `DISABLE_RULE` or `DELETE_RULE` of that same rule. The traffic must be seen first.
- Two operations of different kinds on one rule, except `SET_COMMENT` with `DISABLE_RULE`, which is today's behaviour.
- A delete keeps its 7-day rule.

| Caller | How it fills the form |
|---|---|
| Narrowing result | the server recomputes; each ticked proposed rule becomes one `ADD_RULE` above the analysed rule; untouched cells are `SAME`; values are `ADDRESS`, `NETWORK` or `PORT`; basis `NARROWING` |
| Cleanup run (NARROWING, approved) | the stored rules of the run, the same mapping; the run's approval does not replace the order's approval |
| Plan list (rule decisions) | ticked `DISABLE` decisions become `DISABLE_RULE` through `RuleListResolver`; `NARROW` opens the narrowing window; `TURN_ON_LOG` has no operation yet |
| Rule change screen | the pasted list, resolved as today, gives the four existing operations |
| Request screen (later) | through the planner only, basis `REQUEST` |

## 3. From a value to an object

### 3.1 Check Point

| Step of the scripts | Verdict |
|---|---|
| Host by exact address, not by name | stays |
| Several hosts with one address: "not a collision name first" | too vague; see the choice rule below |
| "Multiple objects have the same IP address" passed over | stays, only when it is the only warning; needs approval (section 9) |
| Never use the gateway or other object that has the address | stays |
| Network by address and mask | stays; ranges were missing and are added |
| Service by known names, accepted only when the port matches | stays as a lookup by port; see the checks below |
| A taken name with another value stops | stays; never an automatic second name |
| Group must not exist or have exactly the wanted members | stays; members compared by UID |
| Time object must not exist or have the same end; read back | stays |
| Remembered during one run; new objects counted and listed | stays; the list is also the forecast on the confirmation page |

Choice between equals, in this order: an object the anchor rule already uses; an object whose name fits the installation's format; then the first by name. The page shows which was chosen.

A service is accepted only when:
- the protocol and port match, and
- no other property differs from a new service. The list of those properties is `UNKNOWN` until read from documentation.

The scripts created only tcp services; udp is added.

A first attempt refused with the same-address warning is a clear answer and changed nothing. The second request with the warning passed is a new request with its own ledger row. Whether the manager can pass over only that one warning is `UNKNOWN`.

Objects of the global domain may be used and are never created or changed. New objects are created in the job's domain, in the same session as the rules, so one publish or one discard covers both.

### 3.2 Palo Alto

- Search order: the job's device group, its parent groups, then Shared. Reuse from any of them.
- Create only in the job's device group, never in Shared. Shared is outside the contract's scope and outside the partial commit.
- A wanted name that exists higher up with another value is refused. A device-group object must never shadow a shared one.
- Address objects, address groups, services, service groups and schedules are the kinds needed. Their paths and elements are `UNKNOWN`: the repository has only the rules path.
- Whether a rule may hold a literal address without an object is `UNKNOWN`. If yes, fewer objects are needed.

### 3.3 Both vendors

- Every created object is read back and compared before it is used in a rule.
- A reused object or group can be changed later by someone else, which would widen our rule. The engine cannot prevent this. It reuses a group only with exactly the wanted members, and the follow-up check of section 7 compares again.
- Limits of name and description length, and refused characters, are `UNKNOWN` in the repository for both vendors. The settings carry them per kind and vendor. They must be entered from official documentation and confirmed on test objects before the vendor switch is turned on.
- Take back before publish or commit: discard (Check Point), or delete from the candidate and prove it (Palo Alto).
- Take back after: the objects stay and are listed. Deleting them needs a "where used" read and a delete request, both new approvals.

## 4. Writing a rule

### 4.1 Place, columns, name

| | Check Point | Palo Alto |
|---|---|---|
| Place | `add-access-rule` with position above the anchor UID | `set` the new entry, then `move` before the anchor's name |
| Several above one anchor | written in listed order, each above the anchor; the result is the listed order | the same, one move each |
| Taken over | track, captive portal setting, install-on, untouched cells with negation | the anchor's live content with source, destination, service, name and description replaced, and the UUID left out |
| Always | the anchor's action, which must be accept; enabled | action allow; not disabled |
| Identity afterwards | the UID from the answer | the name; the UUID from the proof read |

Old rules the engine refuses, for a person to look at:
- disabled, or not an accept rule;
- opens an inline layer;
- has a VPN or content condition;
- has a time or schedule when the order sets an end. Whether one rule may hold two time objects, and what that means, is `UNKNOWN`.
- Palo Alto: a service of `application-default` that the order replaces with ports. The ports could be wider than what the application allows by default.

Install-on and target are taken over as they are, because the same condition on a narrower rule opens nothing. The scripts refused VPN and content; I keep that for the first version (decision 4).

**The same request twice.** The name is a label, not the key. The key is the order id and the operation index, stored with the job.
- Before each add the live rulebase is searched for a rule with the rendered name directly above the anchor.
- Same content: the operation is `PROVEN` as "already there" and named.
- Other content: refused with `NAME_TAKEN`.
- This also settles a lost answer to an add, which the proof list names as not provable today.

**Checksum of the anchor.** The scripts warned when the anchor had changed. The engine skips, as the contract already does for every rule.

### 4.2 Rules with a time limit

- The order carries the end as a date and time "in the clock of the firewall". Which clock each vendor uses for a time object or schedule is `UNKNOWN`. Until it is proven, the page says "time of the firewall" and converts nothing.
- New rule: the engine finds or creates a time object (Check Point) or schedule (Palo Alto) whose name comes from the end date. The same end gives the same object. The same name with another end stops.
- A Palo Alto schedule that is not recurring needs a start. The engine uses the day of writing. The exact element is `UNKNOWN`.
- Existing rule: `SET_END` attaches the object. It is refused when the rule already has a time condition.
- The pattern of the scripts (one rule with an end, one without, above the same anchor) is two `ADD_RULE` operations with index 1 and 2.
- After the end the rule stays and matches nothing. `PolicySchedule` and the expired-skip of `HopPolicyEvaluator` already judge this.
- A daily check in the service, on stored policies, lists rules whose end is within 30 and 7 days or has passed.
- The requester of the order and the security administrators get one mail with counts and a link.
- A rule past its end is offered for the existing delete job. The delete keeps its reason rule.

### 4.3 Formats

One settings page, "Policy editing formats", beside the rule change settings. Only `security_admin` changes it, with a reason. A change ends open approvals, because the digest covers the settings.

Closed placeholders: `{request}`, `{date}`, `{person}`, `{expiry}`, `{note}`, `{old}` (the existing text), `{ruleUidStart}`, `{ruleName}`, `{n}`, `{address}`, `{network}`, `{mask}`, `{protocol}`, `{port}`, `{portEnd}`, `{end}`, `{digest}` (of a group's members).

| Format | Default | Source |
|---|---|---|
| Rule name | `OCO-{ruleUidStart}`, with `-{n}` when an anchor gets more than one rule | the scripts (they added a word; a number is my change) |
| Comment of a new rule | `OCO:{request}` | the scripts |
| Note on an old rule | `{old} OCO:{note}`; mode "after the old text" | the scripts |
| Replace a word | off; when on, an existing `OCO:<any note key>` is replaced instead of added | new |
| Host | `H_{address}` | the scripts |
| Network | `N_{network}_{mask}` | the scripts |
| Service lookup | by port; names `TCP{port}`, `TCP_{port}`, `A_tcp_{port}`, `tcp{port}` are examples of what is found | the scripts |
| Service, range, group, time object when created | not in the brief: `UNKNOWN` what the scripts wrote; proposed `TCP_{port}`, `R_{address}_{addressEnd}`, `G_OCO_{request}_{n}`, `T_OCO_{end}` | to confirm |

Rules of the page:
- The modes for a comment are: before the old text, after it, or replace a word.
- A preview renders every format on fixed examples, per vendor, with the length beside the limit.
- A format whose longest possible result passes the limit, or holds a refused character, cannot be saved.
- At run time a name is never cut. A name that is too long refuses that operation.
- Old comment text is never cut. A note that does not fit is refused and named (`COMMENT_DOES_NOT_FIT`). For a disable, the rule is disabled without the text, as the record says.
- Characters in values are mapped by a closed table (for example `/` to `_`).
- `{person}` writes a login name into the manager. It is off in the defaults.

## 5. Proof before publish or commit

The proof runs twice with the same code. In the service it runs on the stored policy, for the confirmation page. In `ui2-change` it runs on the live read after writing; that one decides.

| Question | What is computed | Data |
|---|---|---|
| No new rule opens more than the old rule | each cell of the new rule, resolved from the objects read back, is a subset of the anchor's cell (negation as complement); all other columns equal the anchor; same action | live rule, live objects |
| A cell cannot be resolved (dynamic object, application, user group in a narrowed cell) | `CANNOT_BE_PROVEN`; the operation is refused | the same |
| An earlier rule covers or denies it | for basis `NARROWING` this is information only (see below); a fully covered new rule is named "already covered above" | live rulebase of the layer |
| The order is right | the rulebase after equals the rulebase before with the new rules inserted at their places and the moved rules at theirs; compared by UID (Check Point) or name and UUID (Palo Alto) | two whole-rulebase reads |
| Nothing else changed | every other rule is equal by `RuleComparison` to the first read; the created objects are exactly the forecast | the same; Palo Alto also the change summary (P2) |

Why "covers or denies" is not a safety question for narrowing: a new rule that is a subset of the anchor, with the same action and the same other columns, directly above it, changes the verdict of no packet. Everything above treats that traffic as before, and the anchor would have accepted it. This is the main safety argument of the first version. For basis `REQUEST` it is false, and that basis needs its own proof.

A live run that needs to create an object the approved forecast did not show stops with `PLAN_CHANGED`.

Check Point today proves rule by rule (contract 6.2). The whole-rulebase comparison of the scripts is added for jobs with `ADD_RULE` or `MOVE_RULE`. It uses the read that C2 already names.

The move defect of the scripts (a rule placed one too low inside its section): the place is read after each move. One more move is sent as a new request with its own ledger row. After that it is refused.

## 6. The two clicks

Plainly: it is two clicks, one request number and one typed number. The typed number is contract section 5 and stays.

**Click 1.** In the region "Narrower rules", beside `Send to approval`, there is one new button: `Write these rules…`.
- It is enabled when at least one rule is ticked, the `change` module is installed and the person may prepare.
- Otherwise it is greyed with the reason in words.
- It works for the exact and, if decision 3 is yes, the practical proposal.
- The file is uploaded and calculated again, as `Send to approval` does today.

**The confirmation page**, "Write N rules above rule `<name>`":
- Head: manager, policy and layer or device group, the old rule, "as collected on `<time>`".
- Table: one row per new rule with name, source, destination, service, end, and "opens K combinations that were not observed".
- "Objects": found F, new M, each named; which of several equals was chosen.
- "Taken over from the old rule": the columns.
- "Checks": one line each for contained in the old rule, order, switches, pin, credential may write.
- A fixed sentence: "The rules are published, not installed. The old rule stays enabled below them."
- Fields:
  - `Request number` (required);
  - `Ends on` (optional);
  - `Credential` (preset for the target);
  - the business-hours confirmation when it applies;
  - `Type the number of rules`.

**Click 2.**
- For a `security_admin` the button is `Write N rules`. This is the approval and the start.
- For an `operation_admin` it is `Send for approval`. A `security_admin` opens the same page from the rule change screen.
- After it, the existing live view opens.

| Addition | Where | Problem it solves |
|---|---|---|
| Button `Write these rules…` | narrowing result | today the ticked rules leave the product as CSV and are written by a script |
| Confirmation page | `change` module, opened from Policy | one place that shows exactly what will be written and created, before approval |
| Settings page "Policy editing formats" | beside the rule change settings | names and comments were fixed in script code |
| Job rows grouped by order, with operation kind | rule change screen, a new column | a job can now hold more than one kind |
| Card "Narrowed rules to follow up" | Plan tab, beside the lists | see section 7 |
| Card "Rules that end soon" | Plan tab, beside the lists | see section 4.2 |

Nothing existing is renamed, moved or removed. The module contract needs for Policy the sentence it already has for Operations: an entry may stand in Policy while its routes, rights and writes belong to `change`.

## 7. After the writing

Until a person installs the policy or pushes the device group, the new rules carry nothing. The job ends `DONE` with the words "published, waiting for installation".

How the person learns that the new rules carry the traffic:
- After the next collections the card "Narrowed rules to follow up" shows, per order: days since the writing, hits of each new rule, and hits of the old rule since then. These come from the stored hit data of both vendors.
- The strong check is a newer log, uploaded again in "Narrow this rule from a log" for the old rule. What still reaches the old rule is listed.
- When the old rule's hits stay at zero, the Plan list gives it `DISABLE` by its own method.
- The card has `Disable the old rule`. It opens the existing rule change screen with that rule filled in.
- Delete follows after 7 days through the existing job.

A note written on the old rule changes its last-modified date. The Plan method then answers `WAIT / CHANGED_RECENTLY` for 60 days. For this reason notes on the old rule are off by default (decision 5).

Taking everything back:
- Before publish or commit: discard or take back, as today.
- After: `Take back this order` builds a delete job for the rules the order created. They are found by the UID or UUID recorded at the proof and compared with what was written. A rule changed since is skipped and named.
- It uses the approved delete lines and needs the written reason.
- Notes are restored from the copy.
- Objects stay and are listed.

## 8. Failures

| Failure | How it is noticed | What the person sees |
|---|---|---|
| Anchor changed, disabled or gone since the approval | live comparison before the first write | "Skipped: the old rule changed"; its operations are not written |
| Same address held by a gateway or other object | the manager's warning | the first version stops that rule; later, passed over once and named |
| Name taken with another value | live lookup | "Refused: name `<kind>` is in use with another value" |
| Group exists with other members | live lookup | the same, for the group |
| Name or comment too long, or refused character | renderer, before any request | refused on the confirmation page; never cut |
| The live run needs an object the page did not show | forecast comparison | `PLAN_CHANGED`; check again |
| New rule not contained in the old rule | proof of section 5 | job stops before publish; session discarded or lock kept |
| Rule landed at the wrong place | read after the write or move | one more move; then refused |
| Foreign change during the run | whole-rulebase comparison | stop before commit or publish, as today |
| Lost answer to an add | search by name and content above the anchor | settled as proven, or `UNCLEAR` |
| Lost answer to an object creation | lookup by value | settled by the read; never sent again |
| Publish or commit failed, partial or without end | as contract 6.1 and 6.2 | unchanged: discard, or wait for a person, or `UNCLEAR` |
| Process died | contract 6.3 | reads only, then waits |
| A switch turned off in the middle | before the next request | stopped; what was written is named |
| Proposal changed between analysis and click | result digest differs | "The result changed, look at it again"; nothing is saved |
| End date in the past, or the rule already has a time | check | refused on the page |
| Policy not installed after writing | follow-up card shows no hits | "No hits yet: has the policy been installed?" |
| A Check Point session left by a dead process | open item 3 of the proof list | `UNCLEAR`; unchanged, still open |

## 9. New requests for approval

None of these is approved. Exact command names, fields and paths that are not in the contract are `UNKNOWN` and must come from official vendor documentation before the line is frozen. I did not fill them from memory. Each row needs the vendor's official API reference for that request.

| # | Vendor | Request | Why | What it can break |
|---|---|---|---|---|
| N1 | Check Point | read objects by address, network and mask, port, name (hosts, networks, ranges, services, groups, time objects), also global ones | find before create | nothing; a read |
| N2 | Check Point | create a host, a network, an address range | values with no object | a duplicate object; a wrong object used by others later |
| N3 | Check Point | create a tcp and a udp service with "match for any" off | ports with no object | a service that changes matching of other rules if the flag is wrong |
| N4 | Check Point | create a group with members | long lists; "networks behind the firewall" | a group reused by others and changed later |
| N5 | Check Point | create a time object with an end | rules with an end | a wrong end cuts or prolongs access |
| N6 | Check Point | pass over the same-address warning on N2 | seen on the real manager | hides other warnings if it cannot be limited to one |
| N7 | Check Point | `add-access-rule` with composed fields (C6 is approved only from a stored copy) | the new rule | a rule that opens traffic if the proof is wrong |
| N8 | Check Point | `set-access-rule` with only the comment | notes | old text lost if the limit is misjudged |
| N9 | Check Point | `set-access-rule` with a time object | end date on an existing rule | the rule stops matching at the end |
| N10 | Check Point | `set-access-rule` with a new position | moves | order changes the verdict of traffic |
| N11 | Check Point | "where used" read and delete of an object we created | take back of objects | deleting an object someone started to use |
| N12 | Panorama | read address, service, group and schedule objects of the device group, its parents and Shared | find before create | nothing; a read |
| N13 | Panorama | `set` an address object, address group, service, service group, schedule in the device group | values with no object | shadowing a shared object |
| N14 | Panorama | `set` a composed rule and `move` it before a rule (P8 is approved only from a stored copy) | the new rule | as N7; a rule left at the bottom if the move fails |
| N15 | Panorama | `set` the description only; `set` the schedule of a rule | notes, end date | as N8 and N9 |
| N16 | Panorama | `move` an existing rule | moves | as N10 |
| N17 | Panorama | delete of an object we created, from the candidate | take back | as N11 |

To be measured on test objects and recorded: name and comment limits, refused characters, the clock a time object uses, whether the partial commit carries new objects of the device group, and the UUID of a rule after `set` and `move`.

## 10. Smallest first version and the steps

**First version:** Check Point, one order per job, one anchor, `ADD_RULE` only. Hosts, networks and tcp or udp services; no groups, no end date, no notes, no moves. Called from the narrowing result with two clicks.

| # | Step | Its test |
|---|---|---|
| 1 | Order form records with validation (`platform/policyedit`) | every unknown word, field or combination is refused |
| 2 | Format records, renderer, defaults | the defaults give the names of the scripts; too long is refused, never cut |
| 3 | Containment proof moved to platform-core, with negation and the `application-default` refusal | existing `RuleTighteningValidator` tests pass unchanged; new cases |
| 4 | `EditCompiler`: order and stored policy to a plan with forecast | fixtures: found, new, several equals, taken name |
| 5 | Migration: operation rows and order on the rule change job | Postgres test; old jobs read unchanged |
| 6 | Digest and approval over operations | any change ends the approval; the digest of an old job is the same as before |
| 7 | Service route that recomputes the proposal and builds the draft | wrong digest is refused; no value is taken from the browser |
| 8 | Simulator: object reads and creations, the same-address warning, add above a UID | `CheckPointSimulatorTest` |
| 9 | `CpObjects`: find, choose, create, read back, with ledger | each branch of section 3.1; lost answer settled by lookup |
| 10 | `CpRunDriver` handler for `ADD_RULE` | written above the anchor; lost answer settled by search; same order twice writes nothing |
| 11 | Whole-rulebase and containment proof before publish | a foreign change, a wrong place and a wider rule each stop before publish |
| 12 | Request line entries, gate rows only for approved lines | the pattern of `RuleChangeRequestsHaveNoGateRowTest` |
| 13 | Crash at every ledger row for the new handler | the existing crash test, extended |
| 14 | Button and confirmation page, fixtures in masked form | frontend tests, the render harness and the privacy gate |
| 15 | Formats settings page with preview | frontend test; a refused format cannot be saved |

Steps after it, each the same size:
- Palo Alto objects, add and move, proof (four steps).
- Groups.
- End date and the "ends soon" card.
- Notes.
- Moves.
- The follow-up card.
- "Take back this order".
- Cleanup run and Plan list as callers.
- Approval of several orders in one list.
- The collector.
- Basis `REQUEST` with the planner.

**The way to the first real rule**, per vendor, each step on the Product Owner's word:
1. The contract amendment is frozen, the lines of section 9 for that step are approved, and the stop of manager reads is lifted for the named test.
2. The limits are entered from documentation.
3. The Product Owner makes one enabled accept rule by hand that matches no traffic (documentation addresses, a port range).
4. The engine writes three rules above it:
   - one address and one port;
   - a network, with one existing and one new service;
   - a rule with `SAME` on one side.
5. Publish or commit, proof read.
6. The same order is sent again and must write nothing.
7. "Take back this order" deletes the three rules.
8. Then 10, 100 and 500 rules, asked again each time, as the contract says.

## 11. What I would refuse or do differently

- **"Two clicks" without approval.** The approval by a `security_admin` with the typed number stays. For that role it is the second click.
- **The name as proof that a rule is already there.** The scripts relied on it. The engine uses the order id and compares content.
- **Writing into a clone matched by content and order** (script D). That is equality inferred from similarity. Not built.
- **Automatic widening of an existing rule.** It opens new traffic and has no containment proof. It stays a proposal for a person until it has its own decision.
- **A place from an unproven path.** Refused, always, also with a person in between; the person may choose the place by hand (`PERSON_CHOSEN`).
- **Creating objects in Shared or the global domain.** Never.
- **A general "edit any column" operation.** The list is closed; each new kind is a new line to approve.
- **A second writing program for volume.** One copy is enough. More copies would break "one job per manager".
- **Install and push.** They stay out. The honest result is "published, not installed", and the 400 rules a week still wait for a person at that point.
- **Free text in comments or names.** Only the request number, checked by a pattern.
- **Starting with both vendors.** One vendor first, on three rules.

## 12. Decisions for the Product Owner

**1. How the FROZEN contract grows.**
- A: a version 2 that supersedes it, old sections word for word, new scope and request rows.
- B: a second contract beside it for writing.
- For A: one engine, one authority. Against A: the frozen text is opened again before its first real run.
- For B: the frozen text is untouched. Against B: two contracts for one run frame will disagree.
- Recommendation: A.

**2. What an approval belongs to.**
- A: the order; approved orders are collected into a job without a second approval.
- B: every collected job is approved again.
- For A: volume works, and who asked stays clear. Against A: the approver does not see the final batch.
- For B: the strictest. Against B: 150 orders a day are not workable.
- Recommendation: A, with the collector refusing orders that touch the same rules.

**3. May the practical proposal be written directly?**
- A: yes, exact and practical.
- B: exact only, as the cleanup run.
- For A: it is what was done by hand, and the proof is containment in the old rule. Against A: it opens combinations that were not observed.
- For B: nothing unobserved is opened. Against B: 32 rules instead of 13, and addresses that change break.
- Recommendation: A, with the number of unobserved combinations on the confirmation page.

**4. Old rules with a VPN, content or time condition.**
- A: refuse, as the scripts did.
- B: take the condition over unchanged.
- For A: no vendor meaning is assumed. Against A: those rules stay for manual work.
- For B: more rules can be narrowed. Against B: it rests on semantics not yet proven here.
- Recommendation: A for the first version. Install-on and target are taken over in both choices.

**5. Notes on the old rule (`OCO:Review`, `OCO:Disable`).**
- A: off by default.
- B: on, as the scripts.
- For A: the Plan list does not put the rule into 60 days of waiting. Against A: the manager itself shows no trace on the old rule.
- For B: the trace is visible in the manager. Against B: every noted rule shows `WAIT`.
- Recommendation: A. The new rules carry the request number, and the follow-up card holds the link.

**6. First vendor.**
- A: Check Point.
- B: Palo Alto.
- For A: the scripts are the reference and parts were seen on the real manager. Against A: its object and warning behaviour is the most complex.
- For B: one lock and a candidate comparison that already exists. Against B: no script reference, and more `UNKNOWN` paths.
- Recommendation: A.
