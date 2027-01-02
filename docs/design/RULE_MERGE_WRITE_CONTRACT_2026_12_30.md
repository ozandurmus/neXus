# Writing a rule merge (Policy Insights I5, Check Point): contract

## Status

`FROZEN -- PO APPROVED 2026-12-30`. It replaces `RULE_MERGE_WRITE_CONTRACT_DRAFT_2026_12_30.md`.

The Product Owner was shown the request list of section 7 of the draft in chat and answered: **"Evet, onaylıyorum"** (yes, I
approve). Told with it: no policy install, the old rules are not deleted, the first try is on test rules, the hit count of the
merged rule starts at zero. The approval is recorded in `PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE.md`, amendment
"writing a merge".

He answered the request list, not the ten open questions of the draft. Section 9 holds a working answer for each; he can change
every one of them.

The frozen contracts stay as they are: `RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md` ("the first contract") and
`RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md` ("version 2"). What this contract does not say is as there.

## 1. What exists today

`Show the merged rule…` on an I5 insight (`POST /api/v2/policy/policies/{id}/merge-preview`, `MergeCompiler`). It plans on the
stored policy, stores nothing and contacts no manager. The same plan is what a job is made from:

- **the merged rule**: name from the stored rule name format, the request number as its comment, the first old rule's cells with
  the union in the one differing cell, the first old rule's action, track and install-on;
- **the old rules**: they stay and would be disabled;
- **the place**: directly above the first old rule, with every enabled rule between the old ones checked;
- **not wider**: every connection the merged rule allows is allowed by one of the old rules;
- **nothing lost**: every old rule is inside the merged rule.

An object that cannot be read gives "cannot tell", which is never shown as proven.

## 2. Scope

In: Check Point management domain, ordinary ordered access layer, one I5 finding per job (two adjacent rules), one merged rule,
the old rules disabled, one publish.

Out: install and push; deleting the old rules (a later delete job, as after any disable); creating or changing objects, because the
merged rule only uses objects the old rules hold; changing a cell of an existing rule; NAT; inline layers; the Global domain;
`ignore-warnings`, `ignore-errors`; Palo Alto (section 8).

Refused at planning, as the preview does: a rule that is disabled, does not accept, opens an inline layer, is negated, or has a
content, VPN or time condition; another track or install-on; a merged rule that is wider or loses traffic; a place that is not
safe. `CANNOT_TELL` in a proof or in the place is never written.

No limit by number: a large number warns (version 2, amendment 2026-12-29).

**The job.** Type `rule_change_cp`, action `WRITE`, with the rehearsal or real run choice, the approval, 24 hours, number of rules,
business-hours confirmation, switches, write permission per domain and credential of a write of new rules. The client sends the
finding, the request number, the policy age it saw, a job name and the rehearsal choice; the service plans again from the stored
policy. Only a plan whose state is `PROVEN` becomes a job, and only such a job can be approved.

**The number a person types** is the number of rules the job touches: the merged rule and every old rule, so 3 for two old rules.
The take back asks for the same number. The day number counts new rules only, so a merge adds one to it.

## 3. Order of the steps in one session

Roles, switches, approval, ledger first, copy first and the states are those of version 2, section 1.2. The approval digest
covers the merged rule in full, the cell that holds the union, each old rule's UID, name and content digest, the place, the UIDs
of the enabled rules between, and the comment each old rule gets.

1. Sign in read-write. Look for an earlier session of our account with changes.
2. Read the package, the whole layer and each old rule in full. Compare each with the approval, their order and the enabled rules
   between them too. Compare the live action settings of the old rules with each other.
3. Read the objects the proofs depend on, group members included, of the old rules and of the rules in between. A cell with the
   very same objects on both sides needs no read. **Prove again, live:** not wider, nothing lost, place safe.
4. Store the copy: every old rule in full, the layer's rule UIDs in order, every request body.
5. **Create the merged rule** directly above the first old rule, enabled.
6. **Prove it:** read it back by the UID the manager returned; cells, action, track, install-on, name, comment and place equal the
   plan; both proofs once more.
7. **Then disable the old rules**, one by one, in policy order.
8. Read the layer and all these rules again. The old rules differ only in enabled state and comment; every other rule keeps its place.
9. **One publish.** Only a task that ends `succeeded` counts.
10. Sign out; a new read-only session reads everything again: `PROVEN`. Result line: "published, not installed".

**Rehearsal.** Steps 1 to 8, then the discard and its proof in a new session instead of 9 and 10. While the old rules are locked a
second read-only session looks at them. A real run needs a rehearsal of the same order that ended Done in the last 7 days, with
every fact of version 2, section 3.3 that this order depends on settled, and these: a disable beside the unpublished new rule was
accepted, the old rules read back as only disabled with the new comment.

**All or nothing.** Any stop before the publish discards our own session. The old rules are never published as disabled without
the merged rule, and the merged rule is never published while the old ones stay enabled.

## 4. Stops

| Stop | At step | Ends | On the manager |
|---|---|---|---|
| An earlier session of our account holds changes | 1 | `STOPPED` | that session, untouched |
| An old rule changed, is gone or is locked; the order of the old rules or the enabled rules between them is not the approved one | 2 | `STOPPED` | nothing of ours |
| The action settings differ or are not shown | 2 | `STOPPED` | nothing of ours |
| Wider, traffic lost, place not safe, or cannot tell on live data | 3 | `STOPPED` | nothing of ours |
| Refused or warned creation; the name is in use | 5 | `STOPPED` | discarded |
| The rule read back differs from the plan or a proof fails | 6 | `STOPPED` | discarded |
| A disable is refused | 7 | `STOPPED`; the others are not tried | discarded |
| Something else in the layer changed | 8 | `STOPPED` | discarded |
| Lost answer to a write | 5, 7 | settled by one read, else `UNCLEAR` | discarded; `UNCLEAR` blocks the manager until settled |
| Publish `failed` | 9 | `STOPPED` | discarded |
| Publish lost, partial or without end | 9 | `UNCLEAR`; never sent twice, never discarded | unknown; a person looks |
| Difference after the publish | 10 | `UNCLEAR` | as published; nothing is changed back by itself |
| Switch off, certificate changed, process died | any | as version 2, section 4 | as there |

The first contract skips a refused rule of a disable job and goes on. A merge must not: here one refused disable stops everything.

## 5. Take back

A new job from the finished merge job, made with the take back form of that job, with its own approval and a written reason. In one
session: read the merged rule and every old rule and compare them with what the job wrote; enable the old rules, one by one, with
their old comments; read them; **only then** delete the merged rule; read the layer; one publish; proof in a new session. All or
nothing as above.

Refused, not skipped, when the merged rule or an old rule is no longer what the job wrote: deleting the merged rule without its old
rules would stop traffic. An old rule that was deleted since cannot be enabled; the job then stops and names it. It also stops when
the old rules no longer stand below the merged rule in their order, because enabled there they would decide other traffic. Other
enabled rules between them than at the merge are a warning.

What a gateway enforces changes only when a person installs. If a person installed after the merge, a person installs again after
the take back.

## 6. What is lost

**Hit counts and logs of the old rules do not go over to the merged rule.** It is a new rule with a new UID: its hit count starts at
zero, and logs written before stay under the old rules' UIDs. While the old rules stand disabled their own counts can still be read.
Consequences:

- the merged rule looks new to every usage view until it has hits of its own;
- a person who asks who used an old access has to search the logs with the old rules' UIDs;
- whether the merged rule carries the traffic is only visible after an installation, in its own hits.

The preview says this for every merge.

## 7. Requests it uses

All approved by the Product Owner for merging on 2026-12-30. An approval for one use is not an approval for another. No line is new
in form, and nothing outside this list is sent by a merge or its take back.

| Line | Request | Use | Job |
|---|---|---|---|
| C1 | `login`, `logout` | write session, proof session | merge, take back |
| C2 | `show-package`, `show-access-rulebase`, `show-access-rule`, `show-task` | read the layer, the old rules, the merged rule, the publish task | merge, take back |
| W10 | `show-sessions` | an earlier session of our account | merge |
| W2 | `show-object` `{uid, details-level: "full"}` | live value of every object in the proofs | merge |
| W8 | `add-access-rule` above a rule UID | create the merged rule above the first old rule | merge |
| C3 | `set-access-rule` `{layer, uid, enabled: false, comments}` | disable each old rule | merge |
| C7 | `publish`, `discard` | one publish; discard at every stop | merge, take back |
| C4 | `set-access-rule` `{layer, uid, enabled: true, comments: <old text>}` | enable each old rule | take back |
| C5 | `delete-access-rule` `{layer, uid}` | delete the merged rule | take back |

Not approved for a merge and never sent by one: `show-objects` (W1), the creation of an object (W3-W7), a comment alone (W9),
`add-access-rule` from a stored copy (C6), `install-policy`, `ignore-warnings`, `ignore-errors`.

What version 2 marks `UNKNOWN` for these lines stays `UNKNOWN` here until its test has settled it. New for a merge, and also
`UNKNOWN`:

- whether the manager accepts C3 on a rule beside an unpublished new rule of the same session. The rehearsal settles it; a refusal
  stops the job, discards everything and keeps the manager's own text;
- whether the publish check objects to a rule that covers disabled ones. The rehearsal cannot settle it; the first real run on
  test rules does.

## 8. Palo Alto: what would differ

Named only; nothing is built and the preview refuses it.

- A rule is identified by its name in a device group, before or after the local rules; a new name must be free in the whole path.
- Zones, users, application, category, profiles, log setting, tags and target must be equal too. I5 may then differ in
  the application cell, which the Check Point preview does not merge.
- A rule is created and then moved (`set`, `move`), so the place is proven after the second request.
- There is no private session: changes stand in the shared candidate configuration. "Discard" is taking back each change, and
  the commit rules of `PO_DECISION_RECORD_2026_12_29_PAN_WAIT_AND_COMMIT_EVERYTHING.md` apply.
- Its own request list (P and A lines) needs its own yes. A push to firewalls stays prohibited.

## 9. Working answers to the ten questions of the draft

Each line is a **working answer of the Product Owner seat; he can change it**.

1. The comment of each old rule gets the text a disable job writes today, `Disabled by Overwatch job <job name>`, after what stands
   there.
2. The merged rule carries the request number only, as the preview shows.
3. The action settings are compared on the live rules. Different, or not readable, stops before the first write.
4. One I5 finding per job.
5. Rules that drop stay refused, as in the preview.
6. An accept rule between the old ones that logs differently is a warning.
7. The protected sites warn.
8. Deleting the old rules is not part of this job. The existing delete job and its rules apply.
9. Rehearsal first, on test rules that match no traffic.
10. A used rule name is handled as a narrowing handles it: the plan warns, and a refused or warned creation stops the job and
    discards everything. No next number is taken.
