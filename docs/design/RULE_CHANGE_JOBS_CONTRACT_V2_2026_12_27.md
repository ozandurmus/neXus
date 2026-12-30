# Rule change jobs: execution contract, version 2 (writing rules from a narrowing, Check Point)

## Status

`FROZEN -- PO APPROVED 2026-12-27`. It supersedes `RULE_CHANGE_JOBS_CONTRACT_V2_DRAFT_2026_12_27.md`.
Amended 2026-12-28 (how many rules a job holds), 2026-12-29 (numbers warn in rule writing too) and 2026-12-30 (a negated source or
destination; an existing service on the wanted port and the manager's own text); the sections at the end.

Authority: `AGENTS.md`, amendment of 2026-12-27; `PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE.md`, amendment "rule
writing" (decisions a-g). `RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md` (FROZEN, "the first contract") stays in force for disable,
enable again, delete and create again; this version adds the writing of new rules.

**This version covers Check Point narrowing; Palo Alto comes next with its own list.**

A request line gets its gate row and is sent only as approved in section 3. What is marked `UNKNOWN` here is not decided: it must
be settled in the rehearsal (section 6 step 2) and no behaviour may be built on an assumed answer.

Background, not authority: the Fable architecture V2 and its review, and the vendor facts (all DRAFT, orientation only). Facts
about the existing code come from `ui2/worker-change`, `platform/policyedit` and `service/change/EditCompiler`.

## 1. What stays and what changes

"Contract N" below is section N of the first contract.

### 1.1 Stays word for word

| Contract section | Stays |
|---|---|
| 6, "After the restart" (6.3) | all |
| 6.1 Palo Alto batch | all; no Palo Alto change |
| 6.2 Check Point batch | all, for disable, enable, delete and create again |
| 7 Requests | introduction, P1-P9, C1-C7, times, classes; it only grows by the rows of section 3 below |
| 8 Manager identity | all |
| 9 What is shown and kept | all |

### 1.2 Changed sections, in full

Section 1 (scope) is replaced by section 2 below. The others follow.

#### Contract 2. Who runs it

- Module and program `change` (`ui2-change`), own claim role and own database role. Job types `rule_change_pan` and
  `rule_change_cp`; no other program claims them and `change` claims nothing else. The `general` fallback never applies.
  A write of new rules is a `rule_change_cp` job that holds one edit order; there is no new job type and no second program.
- Only `ui2-change` contains the class that sends a class 3 rule or object request. An architecture test holds that fence, as
  `PanConfigSyncFenceTest` does for the configuration sync.
- One job of this kind per manager at a time. Inside a job one request at a time.
- Roles: `security_admin` and `operation_admin` prepare; only `security_admin` approves, runs, decides at a stop and reads rule
  copies. The masked persona reads masked jobs and has no action.
- `ui2-change` takes no order from a browser and computes no proposal. It runs the approved order and proves it on live reads.

#### Contract 3. Switches

Every one is checked before the sign-in, before every rule or object request and before every commit or publish:
1. environment lock `NEXUS_RULE_CHANGE_ENABLED`, default false, in `ui2-change` and the service;
2. database switch per vendor, default OFF; `security_admin` turns it on with a reason, both administrators may turn it off;
3. write permission per target (manager and device group or domain), default no, set by `security_admin`;
4. write permission of the chosen credential for that manager, default no, set by `security_admin`. Any entry of the store may
   be chosen; without the permission the run is refused.

A switch turned off during a run stops before the next request. This includes the discard: unpublished changes then stay in our
session and the job ends `UNCLEAR`. A commit or publish that was sent is followed to its end.

#### Contract 4. States

| Level | States |
|---|---|
| Job | `DRAFT`, `CHECKED`, `APPROVED`, `RUNNING`, `WAITING_FOR_PERSON`, `DONE`, `STOPPED`, `UNCLEAR`, `CANCELLED` |
| Batch | `PLANNED`, `WRITING`, `PROVING_CANDIDATE`, `COMMITTING`, `PROVING_RUNNING`, `DONE`, `STOPPED`, `UNCLEAR` |
| Rule, new object, label | `PLANNED`, `SKIPPED`, `INTENT`, `WRITTEN`, `REFUSED`, `UNCLEAR`, `PROVEN`, `TAKEN_BACK` |

- Only `PROVEN` counts as disabled, enabled, deleted, created or labelled. `DONE` means no rule, object or label is `UNCLEAR`;
  skipped ones are named. A discarded change is `TAKEN_BACK`.
- A new rule that already stands on the manager with the same content is `PROVEN` with the note "already there".
- `UNCLEAR` never leaves by itself. It blocks every new job on that manager until a `security_admin` settles it with a reason,
  after the read-only comparison Overwatch offers.
- A cancelled job with a sent and unanswered request ends `UNCLEAR`, never `CANCELLED`.

#### Contract 5. Approval

The digest covers, in order: action, manager, target, credential reference, settings, the request lines this job can send (no
others), and:
- for disable, enable, delete and create again: per rule its UID, name, layer or owner group and content digest;
- for a write of new rules: the request number; the narrowed rule's UID and content digest; per new rule its name, place,
  comment, three cells, action, track and install-on; per object its type, name and value, or the UID of the reused one; the
  label text; the number of changes.

The person types the number of rules. The approval lives 24 hours, is used once, and any change ends it. Between 08:00 and 20:00
it carries the business-hours confirmation. A delete within 7 days of the proven installation of the disable, or without a
disable job, needs a reason of 5-500 characters. A take back of new rules is such a delete.

A plan with a refusal or a rule in `CANNOT_TELL` cannot be approved. Warnings are shown and do not block.

**A rule or object whose proof is `CANNOT_TELL` is refused, never written.** This holds for the plan, the approval and both live
proofs of the run (section 4, steps 6 and 10).

At most 200 new rules a day per manager are written; the number is changeable in the settings. An order that would pass it is
not run.

#### Contract 6. The run: "Ledger first" and "Copy first"

**Ledger first.** Before every request that changes something (lock, object, rule, comment, commit, publish, discard) one row is
committed: job, batch, rule or object, request id, SHA-256 of the request without secrets, attempt 1, "may have changed
something". No row, no request. Answer, parsed result and time complete the row. **A changing request is never sent twice.** An
answer that is lost, late or not understood is settled only by a read: the wanted state proves it, everything else is `UNCLEAR`
and stops the job.

**Copy first.** Before the first change of a batch every rule of it is stored encrypted: the vendor's full rule, position,
nearest staying neighbours, old text. No copy, no change. One year; read by `security_admin`, each read audited. For a write of
new rules the copy holds the narrowed rule in full, the layer's rule UIDs in order, and every request body that will be sent.

The order of a write of new rules is a new subsection 6.4 of the first contract: section 4 below.

#### Contract 10. Tests and the way to the first real rule

1. **Simulator.** Both managers are simulated over real HTTPS with locks, pending changes, two accounts, slow and lost answers, and
   state that survives a client crash. The order of requests of the Product Owner's scripts is the reference. The product's
   client talks to it unchanged. For new writes it also simulates object reads and creations, a warning, add above a UID and
   discard of objects.
2. **Must be proven there:** lost answer before and after the change; crash at every ledger row; foreign lock; foreign change
   during the lock; name now owned by another UUID; failed, partial and never-ending commit and publish; switch off in the
   middle; certificate changed; account without write right; "take back"; delete of a rule that was enabled again.
   For new writes also: each stop of section 4; a warning on each creation; a taken name; a changed narrowed
   rule; a group of that rule that lost a member (the new rule is then wider and must stop); a new rule that lands at another
   place; the same order twice; take back with a rule changed in between.
3. **Real managers, each step on the Product Owner's word:** three rules made for the test that match no traffic (disable,
   enable, disable, delete, create again), then 10, 100 and 500 real rules. One vendor at a time. New writes go the way of
   section 6.
4. Measured in step 3 and recorded here: what a Panorama lock stops; what the partial commit carries; the UUID after P8; the Check
   Point comment limit; publish time at 10, 100, 500; whether the chosen account may write. For new writes: every `UNKNOWN` of
   section 3, and publish time at 3, 10 and 100 changes.

## 2. Scope of the first write (new text of contract section 1)

This version covers Check Point narrowing; Palo Alto comes next with its own list.

In, **in addition** to disable, enable again, delete and create again of the first contract:
- Check Point management domain, ordinary ordered access layers, basis **narrowing** only, **one order per job**, one narrowed
  rule per order. Exact, exact without noise, practical and fewest-rules proposals may all be written.
- New host, network, address range, tcp service and udp service objects, in the job's domain. Existing objects, also Global
  ones, are reused and never changed.
- New accept rules **directly above** the narrowed rule, enabled, with the request number as their comment.
- The label at the end of the narrowed rule's comment (old text, one space, label).
- One publish, the proof read, and take back of the rules and the label.

Out of this version, refused in code: **Palo Alto**; a request system and basis "request"; **groups** (create or change); an
**end date** or time object; extending or moving a rule; changing any cell of an existing rule; delete of an object; install and push; NAT; inline
layers; the Global domain; `ignore-warnings`, `ignore-errors`, `set-if-exists`; batch add; scripts and `mgmt_cli -r true`.

A narrowed rule is refused when it is disabled, not an accept rule, opens an inline layer, has a negated cell, or has a
content, VPN or time condition (as `EditCompiler` does today). One publish holds at most the number of changes of the largest
step the Product Owner approved (section 6), never above 100 (Check Point recommendation). A larger order is not split.

**Day limit:** at most 200 new rules a day per manager, changeable in the settings. The day is the calendar
day of Europe/Istanbul, a rule taken back still counts, and the number is changed by whoever changes the other rule change limits.

**All or nothing** (decision d, "Hepsini geri al"). Unlike contract 6.2 step 6, a refused or warned creation discards the whole
session and publishes nothing. A half-written narrowing with a "narrowed" label would mislead.

## 3. Every new request, approved line by line

Approved by the Product Owner on 2026-12-27 for writing new rules from a Check Point narrowing ("Evet, hepsi"): W1-W10 (3.1) and
C1, C2, C5, C7 for this new use (3.2). The approval covers the request as written here; another field, command or use needs a
new one. Approval does not prove a field: an `UNKNOWN` or indirect point stays so until its test.

Common to all lines: HTTPS POST to `/web_api/<command>` with the session id in `X-chkp-sid`, from `ui2-change` only, on the
pinned certificate; read 120 s, change 60 s; no automatic repeat; one session per phase, none continued; reads `CLASS_0_READ`,
writes `CLASS_3_CONFIGURATION_WRITE`; a command or field the manager does not know is a refusal and stops the job; no secret is
in a request or answer except the sign-in; only codes, counts and typed steps are logged; no raw reply is kept.

Certainty: **documented** = official vendor page. **Indirect** = vendor Ansible or Terraform page, excerpt or community; the
official API reference could not be read, so no field below is "documented". **UNKNOWN** = not settled; it must be settled in the
rehearsal. Tests T1-T10 are in 3.3.

### 3.1 New requests

**Seen on the real managers.** The Product Owner's scripts published rules with these forms (`mgmt_cli` sends the same parameter
names), and he decided the same day that the product uses them over the API ("Senin yazma seklin ve metodlarinla ... API
komutlarıyla yapabiliyor olmalı"): `add-host` `name, ip-address`; `add-network` `name, subnet, mask-length`; `add-service-tcp`
`name, port, match-for-any: false`; `show-objects` by address; `add-access-rule` above a UID with `name, source, destination,
service, action, track.type, enabled, comments`; `set-access-rule` with `comments`; `publish`, `discard`. Their names are
therefore accepted by the manager; defaults of unsent fields and limits stay with T4-T7. Not seen yet: W5 and W7.

| Line | Purpose | Exact request and fields | R/W | How often | What it can break | How the result is proven | Certainty; test |
|---|---|---|---|---|---|---|---|
| W1 | See that a wanted object name is free. | `show-objects` `{filter: <name>, limit: 500, offset: 0, details-level: "standard"}`; to find an object that already holds the address: `{type: "host" or "network", filter: <address>, ip-only: true, details-level: "full", limit: 500}` | read | once per new object | nothing; a missed name makes the add fail | names compared exactly by us; more than 500 hits stops the job | indirect; exactness UNKNOWN; T1 |
| W2 | Read the real value of an object before a rule relies on it. | `show-object` `{uid, details-level: "full"}` | read | per reused object, per object in a narrowed cell of the old rule (group members too), and in the proof per new object | nothing; a misread value could pass a wider rule | value compared with the plan; unreadable or unknown type stops the job | UNKNOWN; T2 |
| W3 | Create a host. | `add-host` `{name, ip-address}` | write | once per new host | a second object for an address | W2 by the returned UID, before and after publish | indirect; T3, T4 |
| W4 | Create a network. | `add-network` `{name, subnet, mask-length}` | write | once per new network | a wrong mask opens more than planned | the same; subnet and mask compared | field names UNKNOWN; T4 |
| W5 | Create an address range. | `add-address-range` `{name, ip-address-first, ip-address-last}` | write | once per new range | a wrong end opens more than planned | the same; both ends compared | indirect; T4 |
| W6 | Create a tcp service. | `add-service-tcp` `{name, port: "<n>" or "<a>-<b>", match-for-any: false}` | write | once per new service | **can change what other rules with service Any match** if the flag or a default is wrong | W2: port and flag compared | fields indirect; defaults and effect UNKNOWN; T5 |
| W7 | Create a udp service. | `add-service-udp` `{name, port, match-for-any: false}` | write | once per new service | as W6 | as W6 | as W6; T5 |
| W8 | Add one new rule directly above the narrowed rule (C6 is approved only from a stored copy). | `add-access-rule` `{layer, position: {above: <old rule UID>}, name, source: [uid], destination: [uid], service: [uid], action, track, install-on, action-settings, enabled: true, comments: <request number>}`; `action`, `track`, `install-on`, `action-settings` as read from the old rule; no other field | write | once per new rule | **opens traffic** if wrong: place, a cell, a default for a field not sent | C2 read of the rule by UID and of the layer, before and after publish: cells, action, track, install-on, Any in time, content, VPN, place | indirect; defaults of unsent fields and name and comment limits UNKNOWN; T6 |
| W9 | Write the label into the narrowed rule's comment (take back: put the old comment back). | `set-access-rule` `{layer, uid, comments: <old text> <label>}` | write | once per job and once per take back | old comment text lost or cut; the rule's "last modified" date moves | C2 read: comment equals what was sent, everything else unchanged | indirect; limit UNKNOWN; T7 |
| W10 | Find an earlier session of our account that still holds changes. | `show-sessions` `{limit: 500, details-level: "full"}` | read | once per job, before the first write | nothing; the answer names other administrators, only our account's count is kept | count of our sessions with changes | UNKNOWN; T8 |

### 3.2 Requests of section 7 of the first contract, approved again for this new use

The approval of 2026-12-26 was given for disable and delete jobs. A command that is approved for one use is not approved for
another.

| Line | Request | New use | How often | What it can break | Proof; certainty and test |
|---|---|---|---|---|---|
| C1 | `login`, `logout` as written | the write session and the read-only proof session | 2 sign-ins per job | a session left behind | contract form |
| C2 | `show-package`, `show-access-rulebase`, `show-access-rule`, `show-task` as written | read old rule, layer order, rules already there, new rules, publish end | several per job; task every 2 s | nothing; reads | contract form; rule names and comments read back, T6 |
| C5 | `delete-access-rule` `{layer, uid}` | take back only, on rules this job created | once per new rule | removes a rule that started to matter | section 5; contract form |
| C7 | `publish` `{}`, `discard` `{}` | publish our session; discard it at every stop | once each | publish puts the rules in the database, not on a gateway; discard drops our session only | task `succeeded` and proof read; T9, T10 |

C3, C4 and C6 are not used. Not asked: `ignore-warnings`, `add-group`, `add-time`, `where-used`, any object delete.

### 3.3 Tests that settle an UNKNOWN before the first real rule

T1-T10 are `UNKNOWN` and must be settled in the rehearsal. Order for each: (a) read the official API reference; (b) see it on the
real manager in the rehearsal of section 6 step 2, which publishes nothing. A simulator proves our handling, not the manager's
behaviour. A result that differs stops and returns to the Product Owner.

**T10:** the rehearsal sends no publish, so it can only read T10 from the reference and the simulator. On a real manager T10
stays `UNKNOWN`; the run treats every publish that is not `succeeded` as section 4 says (stop or `UNCLEAR`).

| Test | Question | Passes when |
|---|---|---|
| T1 | Does `filter` find an object by its full name, also a Global one? | the existing test host is found; a free name returns no exact match |
| T2 | What does `show-object` return for host, network, range, service, service range, group, group in group? | every value and member matches SmartConsole; anything else is "cannot be proven" |
| T3 | Does a host with an address already in use give a warning or an error, and is nothing created? | the answer is a clear refusal; a `warnings` field in an accepted answer counts as refusal too |
| T4 | Are the W3-W5 field names right? | the object read back equals the sent value |
| T5 | Is a new service really without "match for any", and what other defaults does it get? | read back equal to a service made by hand with that flag off |
| T6 | Unsent time, content, VPN: Any? Place above the UID? Longest name and comment; is a long one cut or refused? | read back as planned; limits recorded |
| T7 | Does W9 lock the rule for others until publish or discard (documented for edited rules)? | a second session cannot edit it |
| T8 | Does `show-sessions` show our dead session and its change count? | the session left by hand is counted; if not, W10 is dropped |
| T9 | Does `discard` remove objects and rules of our session, and release the lock? | SmartConsole shows nothing left |
| T10 | What does a validation error at publish look like? | the task ends `failed`, never a silent partial |

## 4. Order of the run with every stop (contract 6.4)

Before approval the service plans on the stored policy (`EditCompiler`, plus the containment proof) and sends nothing. The run:

1. Claim; switches; pinned certificate. A ledger that already has rows means a restart (6.3: reads only).
2. C1 sign-in, read-write session with the job's name. W10.
3. C2: package holds the layer; all rulebase pages; the old rule with full details.
4. Compare the old rule with the approval: present, unlocked, same content digest.
5. Already there: rules directly above the old rule whose comment holds the request number are read. All planned rules there
   with the same cells, action, track and install-on: nothing is written, the job ends `DONE` "already there" (a missing label
   is then not written either; it is named). Rules the approved plan already showed as there are not written again. Any other
   difference from the plan: `PLAN_CHANGED`.
6. W2 on reused objects and on the old rule's narrowed cells. **Live proof that no new rule is wider than the old one.** A rule
   or object with `CANNOT_TELL` is refused.
7. W1 for each new object name.
8. Copy stored.
9. W9 label (first, so the old rule is locked for others), then W3-W7 objects, then W8 rules in their listed order. A ledger row
   before each.
10. Before publish: C2 again. New rules read back equal to the plan and stand directly above the old rule in order; every other
    rule UID keeps its order; the old rule differs only in its comment; W2 of new objects; the containment proof once more.
11. C7 publish; C2 `show-task` every 2 s up to the set time. Only `succeeded` is success.
12. Sign out; new read-only session; rules, objects, label and order proven again: `PROVEN`. Result line: "published, not
    installed".

"Discard" below means: C7 discard of our own session, then sign out and a read-only look, as in contract 6.2 step 6. It applies
when **anything** was written in the session, an object included. A new session cannot see unpublished changes, so the proof of
their removal is the manager's answer to the discard plus the published state being unchanged.

| Stop | When | The person sees | Stays on the manager |
|---|---|---|---|
| Own unpublished changes (W10) | step 2 | "An earlier session of this account holds N changes. Publish or discard it on the manager." `STOPPED` | that session, untouched |
| Own unpublished changes, W10 dropped after T8 | a lock at step 4, or a refusal later | "Locked by another session" or the refusal code | that session and its locks |
| Foreign unpublished changes | step 4 (old rule locked) or a refusal at step 9 | the same words; we never publish or discard another session | the other person's work, untouched; ours discarded |
| Changed old rule (content, gone, moved layer) | step 4 | "The old rule changed since the approval." `STOPPED` | nothing of ours |
| Plan no longer true | steps 5, 6 | `PLAN_CHANGED` or "would be wider than the old rule: <cell>" | nothing of ours |
| Value cannot be proven (`CANNOT_TELL`) | step 6 | "Cannot be proven: <object>". `STOPPED` | nothing of ours |
| Day limit | before the first write | "The day limit of N new rules would be passed." `STOPPED` | nothing of ours |
| Taken name | step 7, or refusal of an add | "The name <name> is in use." No second name is invented. `STOPPED` | discarded if anything was written |
| Warning on a creation or add | step 9 | the manager's code; "a warning is never passed over". `STOPPED` | discarded |
| Refused write (half-written unit: label or objects written, a later one refused) | step 9 | what was refused and what was discarded. `STOPPED` | discarded. If the discard is not confirmed: our session keeps them, `UNCLEAR` |
| Lost or unreadable answer to a write | step 9 | "No clear answer." First one read: by the returned UID if any, else by exact name (W1) or by name directly above the old rule (C2). The wanted state: go on. Otherwise `UNCLEAR` | discarded; `UNCLEAR` blocks the manager until settled |
| Proof difference before publish | step 10 | which rule or object differs. `STOPPED` | discarded |
| Publish refused | step 11 | the code. `STOPPED` | discarded |
| Publish task `failed` | step 11 | "Publish failed." `STOPPED` after a proven discard | discarded |
| Publish lost, partial or without end | step 11 | "Publish not proven." `UNCLEAR`; never published again, never discarded | unknown: all, part or nothing published. A person looks |
| Proof difference after publish | step 12 | what differs. `UNCLEAR` | published as it is; nothing is changed back by itself |
| Cancelled | before any request | "Cancelled." | before publish: discarded |
| Switch off, certificate changed | before any request | the reason | nothing can be sent: before publish our session keeps the changes, `UNCLEAR` |
| Process died | restart | what a read shows; reads only | the dead session with its changes and locks; a person discards it on the manager |

Because discarding also removes the label, the label never stands without its rules.

## 5. Take back

A new job from a finished write job, approved by a `security_admin` with the typed number and a written reason (5-500
characters), business-hours confirmation when it applies. Lines: C1, C2, C5, W9, C7.

**Removed:** the rules this job created, found by the UID recorded at the proof. A rule whose content, comment, name or enabled
state differs from what was written is skipped and named. The label: the old comment is put back only when the current comment
equals exactly what the job wrote; otherwise it stays and is named.

**Stays:** all created objects (named in a list; deleting them needs "where used" and delete requests, not asked here); the
manager's revision and audit history; whatever policy is installed on the gateways. If a person installed in between, a person
installs again. Hit counts of removed rules are gone with them.

**Warned, not refused:** the old rule is disabled, changed or gone, so removing the new rules may stop their traffic at the next
installation. The approver sees this before typing the number.

**Proven:** in a new read-only session after publish: each removed UID is not found, the old rule has its old content and
comment, and the other rules keep their order. Anything else is `UNCLEAR`.

A rule whose UID never reached us (lost answer) cannot be taken back by a job; a person removes it on the manager.

## 6. The first real use

Before it: the amendment of 2026-12-27 in `AGENTS.md` in force, the lines of section 3 approved (done, 2026-12-27), their gate
rows added, simulator proofs green, any stop of manager reads lifted for this named test, the four switches on for one domain only.

1. **By hand, by a person:** one enabled accept rule that matches no traffic: source `192.0.2.0/24`, destination
   `198.51.100.0/24`, services two hand-made ranges (tcp 40000-40100, udp 40000-40100); also one hand-made single udp service
   inside the range. Published. Overwatch collects policy and objects again, so the plan stands on it. The narrowing result is
   made from a hand-written log file that holds only these documentation addresses.
2. **Rehearsal** (decision e, "Evet, önce prova"): the job runs steps 1-10 of section 4 and then discards instead of
   publishing. Nothing is published. It must settle T1-T9 and every `UNKNOWN` of section 3; for T10 see 3.3. Step 3 does not
   start while one of T1-T9 is open.
3. **Three rules above it:** (a) a new host and a new tcp service; (b) a new network, one existing and one new udp service;
   (c) source unchanged from the old rule, a new address range as destination. Publish, proof read, label. A person compares the
   three rules in SmartConsole.
4. **The same order a second time:** it must end "already there" and write nothing, before and after a new collection.
5. **Take back:** three rules and the label gone, proven; the objects remain and are listed. A person removes them by hand.
6. **Next sizes, each asked again:** 10 rules; then one narrowing with up to 100 changes in one publish. Publish time is
   recorded each time. Nothing above 100 changes, and no other domain, without a new word.

## 7. Known limits and contract deviations of the disable and delete path

Source, not authority: `RULE_CHANGE_JOBS_PROOF_LIST_2026_12_27.md` (DRAFT). "Three known limits" are its open items. "Five contract
deviations" are read here as the five rows of its "Known gaps" table in its first version (commit `0f32da347`).

| # | Limit or deviation | State now | Hits the new operations? |
|---|---|---|---|
| L1 | Palo Alto delete by name can remove a rule that took the name over | open | no; Palo Alto is out of scope |
| L2 | Check Point delete does not notice a change another session published after the job read the rule | open | **yes, take back.** The same gap for the old rule between steps 4 and 9; after W9 the lock closes it (T7), and steps 10 and 12 read it again |
| L3 | A dead Check Point session keeps changes and locks; no request ends another session | open | **yes, more than before:** unpublished rules, objects and the old rule's lock stay until a person discards the session. W10 only finds it |
| D1 | An inline-layer rule stopped late with a wrong reason | closed | no; refused at planning |
| D2 | Package name taken from the job's policy name | closed (stops with the reason) | the same stop applies |
| D3 | A pending change of the own session is not handled (contract 6.2 step 1) | **open** | **yes.** W10 is approved; open until it is built and T8 passes. If T8 fails, W10 is dropped, the deviation stands and must be accepted in writing |
| D4 | Comparison with the approval ignored track, install-on, time | closed | no for the old rule. `EditCompiler`'s "already there" does not compare track; step 5 must |
| D5 | Engine job left `EXECUTING` after a dead process | closed | covered by the same code |

Also open and relevant: a layer held by several packages stops the run (`LAYER_IN_SEVERAL_PACKAGES`); a policy collected before
the `enable-firewall-session` change makes such a rule look changed until the next collection. Seen in code while writing this:
for Check Point the approval lists **every** request line, not those of the action (`RuleChangeRequestLines`); contract 5 above
requires the list of the job, so this must be fixed before the first new write.

Still to be built, none of it done by this contract: the containment proof on live reads (`EditCompiler` has none), object and
label rows in ledger and states (a migration), the driver for W1-W10, the day limit, the take back job.

## Amendment 2026-12-28: how many rules a job holds

Product Owner, 2026-12-28 (translated): "I never asked for limits on using the screen. If someone wants to disable 10
thousand rules, they will be disabled; a warning is another matter." and "There is no limit. Whatever is wanted."

It applies to disable, enable again, delete and create again.

1. **No size limit of use.** A job takes as many rules as the person asks for. The list of at most 2,000 lines is gone.
2. **Above 2,000 rules the screens warn** on the new job page and at the approval: the number, the time it takes, one approval
   for all of them, and that taking the change back takes as long. A warning turns no button off.
3. **One technical ceiling: 50,000 lines** (`TOO_MANY_LINES`), because a checked list is held whole in the memory of the
   service, the browser and the change program (512 MiB). It is not a rule of use; it moves with that memory.
4. **The sizes 10, 100 and 500** of contract 10 name the steps of the first proof on real managers and the sizes at which
   publish time is measured. They do not limit what a person may prepare or approve. Times above the measured sizes, and any
   Check Point time, stay `UNKNOWN`.
5. **Unchanged:** every proof of contract section 6, the same rule by UID and unchanged since the list, locks, the stop after refused
   rules in a row, the switches, the approval with the typed number, the business hours tick, rules per commit or publish
   (1 to 500), and every limit on writing new rules. No new request, gate row or role. No install or push.

## Amendment 2026-12-29: numbers warn in rule writing too

The standing decision of the Product Owner and his deputy, 2026-12-28 (translated): "There is no limit ... if you give a
warning, that is another matter." and "Within the given UID scope you look at whether it can be done or not; you cannot be
the one who decides." On 2026-12-29: Check Point and Palo Alto are treated the same.

It replaces, for writing new rules, every place above that refuses by a number:

1. **Day limit** (contract 5, section 2): 200, or the setting, is a warning figure. "An order that would pass it is not run"
   no longer holds.
2. **The largest step of one job** (section 6; 3 while nothing is stored): a warning figure.
3. **100 changes in one publish** (section 2, "never above 100"): a warning. A larger order is still not split: it is one
   publish. Publish time and behaviour above 100 changes stay `UNKNOWN`.

A warning is shown before approval, can be approved, and is written to the run's log when a real run passes the figure.
Every proof, the rehearsal of the same order, the switches and the approval with the typed number are unchanged. Point 5 of
the amendment 2026-12-28 ("every limit on writing new rules") is replaced by this.

## Amendment 2026-12-30: a negated source or destination

The Product Owner said yes on 2026-12-30 to narrowing and writing for a rule whose source or destination is an exclusion (NOT).
It replaces "has a negated cell" in section 2:

1. A negated source or destination is accepted when every new rule names addresses of its own in that cell. A new rule that would
   keep the negated cell, a negated service and a negated content are refused as before.
2. The new rules are not negated and the narrowed rule keeps its negation. No request, field or gate row is added.
3. The proof, on the stored policy and again live, is that no new address is among the excluded ones; an excluded object that
   cannot be read is not proven.

## Amendment 2026-12-30: an existing service on the wanted port is used

A rehearsal of 33 new rules stopped at its first new service: the manager refused `add-service-udp` for udp 514 with
`err_validation_failed`, and the domain already has a predefined service with a protocol handler on that port. The Product Owner
was asked "Port doluysa yeni servis açmak yerine mevcut servis kullanılsın mı?" and decided "Evet, mevcut kullanılsın".

1. **Which service is chosen** for a wanted tcp or udp port or range. (a) A plain service with exactly this port, as before.
   (b) Else a service of the same protocol with exactly this port, a protocol handler and **no source port**. (c) Else a new one.
   Of several under (b) the manager's usual service of that port comes first (a closed list in code, names compared exactly), then
   the first by name; the others are listed. A service with a source port, or whose range only contains the port, is never
   chosen. When only a service with a source port stands on the port, a new one is planned with the warning that the manager may
   refuse it.
2. **What the person sees.** The preview names the port, the chosen service and its handler, and says that a handler can also let
   through the extra connections that belong to its protocol. It is a warning: no refusal and no extra tick.
3. **Not wider.** In a new rule a service chosen under (b) counts as its port only when it has no source port, no protocol
   signature match and no unknown field. The stored lists do not keep the last two, so only the live proof sees them. In the old
   rule such a service is read as before, with one addition: the same service UID on both sides, also inside a group, is inside.
   No other unknown object becomes known.
4. **The run.** The approved order holds the type, port and UID of a service chosen under (b). W2 reads it at step 6 and in every
   proof, as every reused object: no new request, field or frequency. Another type or port, or a source port, stops the job with
   `PLAN_CHANGED`, in a later proof with `PROOF_OBJECT_DIFFERS`. Another handler does not stop it. The service is never changed or
   deleted. A job stored before this amendment is run as it was approved: it still creates its new service.
5. **The manager's text.** Of a refused changing request the manager's `message` and the `message` texts of `warnings`, `errors`
   and `blocking-errors` are kept: one line, control characters and the session id removed, at most 500 characters together. The
   text is a live line of the job, so it passes that line's redaction and is deleted with it after 30 days; the code stays. The job page
   shows it beside the refused item as the manager's words. aiview sees only that a text exists. A refused sign-in keeps its code
   only. "No raw reply is kept" (section 3) stays true: no answer, header or session id is stored. `ignore-warnings`,
   `ignore-errors` and `set-if-exists` stay out, and an accepted answer with a warning still stops the job.

Not proven yet: **the cause of the refusal** (a second service on the same port is likely; the manager's text of the next refusal
would show it), and **a new rule that uses a predefined service** on a real manager. The next rehearsal has to show both.
