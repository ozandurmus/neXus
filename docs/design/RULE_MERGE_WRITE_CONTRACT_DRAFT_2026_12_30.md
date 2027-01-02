# Writing a rule merge (Policy Insights I5, Check Point): contract draft

## Status

`SUPERSEDED` (2026-12-30) by `RULE_MERGE_WRITE_CONTRACT_2026_12_30.md`, which the Product Owner approved. Historical only.

It approves no request, gate row, job type, migration or setting. Nothing in the product writes a merge.

Origin: `PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE.md`, amendment "rule writing": merging rules is allowed in principle
(point a), and "every other operation or vendor needs its own command list, approved line by line before its first use". This is
the proposal for that list. The frozen contracts stay as they are: `RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md` ("the first
contract") and `RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md` ("version 2").

## 1. What exists today

`Show the merged rule…` on an I5 insight (`POST /api/v2/policy/policies/{id}/merge-preview`, `MergeCompiler`). It plans on the
stored policy, stores nothing and contacts no manager:

- **the merged rule**: name from the stored rule name format, the request number as its comment, the first old rule's cells with
  the union in the one differing cell, the first old rule's action, track and install-on;
- **the old rules**: they stay and would be disabled;
- **the place**: directly above the first old rule, with every enabled rule between the old ones checked;
- **not wider**: every connection the merged rule allows is allowed by one of the old rules;
- **nothing lost**: every old rule is inside the merged rule.

An object that cannot be read gives "cannot tell", which is never shown as proven.

## 2. Scope of a first write

In: Check Point management domain, ordinary ordered access layer, one I5 finding per job (two adjacent rules), one merged rule,
the old rules disabled, one publish.

Out: install and push; deleting the old rules (a later delete job, as after any disable); creating or changing objects, because the
merged rule only uses objects the old rules hold; changing a cell of an existing rule; NAT; inline layers; the Global domain;
`ignore-warnings`, `ignore-errors`; Palo Alto (section 8).

Refused at planning, as the preview does: a rule that is disabled, does not accept, opens an inline layer, is negated, or has a
content, VPN or time condition; another track or install-on; a merged rule that is wider or loses traffic; a place that is not
safe. `CANNOT_TELL` in a proof or in the place is never written.

No limit by number: a large number warns (version 2, amendment 2026-12-29).

## 3. Order of the steps in one session

Roles, switches, approval, ledger first, copy first and the states are those of version 2, section 1.2. The approval digest would
cover the merged rule in full, each old rule's UID and content digest, the place, the UIDs of the rules between, and the comment
each old rule gets.

1. Sign in read-write. Look for an earlier session of our account with changes.
2. Read the package, the whole layer and each old rule in full. Compare each with the approval.
3. Read the objects of every old rule, group members included, and of the rules in between. **Prove again, live:** not wider,
   nothing lost, place safe.
4. Store the copy: every old rule in full, the layer's rule UIDs in order, every request body.
5. **Create the merged rule** directly above the first old rule, enabled.
6. **Prove it:** read it back by the UID the manager returned; cells, action, track, install-on, name, comment and place equal the
   plan; both proofs once more.
7. **Then disable the old rules**, one by one, in policy order.
8. Read the layer and all these rules again. The old rules differ only in enabled state and comment; every other rule keeps its place.
9. **One publish.** Only a task that ends `succeeded` counts.
10. Sign out; a new read-only session reads everything again: `PROVEN`. Result line: "published, not installed".

**All or nothing.** Any stop before the publish discards our own session. The old rules are never published as disabled without
the merged rule, and the merged rule is never published while the old ones stay enabled.

## 4. Stops

| Stop | At step | Ends | On the manager |
|---|---|---|---|
| An earlier session of our account holds changes | 1 | `STOPPED` | that session, untouched |
| An old rule changed, moved, is gone or is locked | 2 | `STOPPED` | nothing of ours |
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

A new job from the finished merge job, with its own approval and a written reason. In one session: enable the old rules and put
their old comments back, read them, **then** delete the merged rule, read the layer, one publish, proof in a new session. All or
nothing as above.

Refused, not skipped, when the merged rule or an old rule is no longer what the job wrote: deleting the merged rule without its old
rules would stop traffic. An old rule that was deleted since cannot be enabled; the job then stops and names it.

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

## 7. Requests it would use

"Approved for" names the use the Product Owner approved. **An approval for one use is not an approval for another: every line below
still needs the Product Owner's yes for merging.** No line is new in form.

| Line | Request | Use in a merge | Same line approved for | Yes for merging |
|---|---|---|---|---|
| C1 | `login`, `logout` | write session, proof session | disable, enable, delete, create again; narrowing | **needed** |
| C2 | `show-package`, `show-access-rulebase`, `show-access-rule`, `show-task` | read the layer, the old rules, the merged rule, the publish task | the same | **needed** |
| W10 | `show-sessions` | an earlier session of our account | narrowing | **needed** |
| W2 | `show-object` `{uid, details-level: "full"}` | live value of every object in the proofs | narrowing | **needed** |
| W8 | `add-access-rule` above a rule UID | create the merged rule above the first old rule | narrowing (above the narrowed rule) | **needed** |
| C3 | `set-access-rule` `{layer, uid, enabled: false, comments}` | disable each old rule | disable jobs | **needed**: here in the same session as a new rule |
| C7 | `publish`, `discard` | one publish; discard at every stop | the same as C1 | **needed** |
| C4 | `set-access-rule` `{layer, uid, enabled: true, comments: <old text>}` | take back: enable each old rule | enable-again jobs | **needed** |
| C5 | `delete-access-rule` `{layer, uid}` | take back: delete the merged rule | delete jobs; take back of a narrowing | **needed** |
| W1 | `show-objects` | not used: no object is created or searched by name | narrowing | not asked |
| W3-W7 | `add-host`, `add-network`, `add-address-range`, `add-service-tcp`, `add-service-udp` | not used: no new object | narrowing | not asked |
| W9 | `set-access-rule` `{layer, uid, comments}` | not used: the comment goes with C3 | narrowing | not asked |
| C6 | `add-access-rule` from a stored copy | not used | create again | not asked |

What version 2 marks `UNKNOWN` for these lines stays `UNKNOWN` here until its test has settled it. New for a merge, and also
`UNKNOWN`: whether the manager accepts C3 on a rule beside an unpublished new rule of the same session, and whether the publish check
objects to a rule that covers disabled ones. A rehearsal that discards instead of publishing can settle the first, not the second.

## 8. Palo Alto: what would differ

Named only; nothing is built and the preview refuses it.

- A rule is identified by its name in a device group, before or after the local rules; a new name must be free in the whole path.
- Zones, users, application, category, profiles, log setting, tags and target must be equal too. I5 may then differ in
  the application cell, which the Check Point preview does not merge.
- A rule is created and then moved (`set`, `move`), so the place is proven after the second request.
- There is no private session: changes stand in the shared candidate configuration. "Discard" is taking back each change, and
  the commit rules of `PO_DECISION_RECORD_2026_12_29_PAN_WAIT_AND_COMMIT_EVERYTHING.md` apply.
- Its own request list (P and A lines) needs its own yes. A push to firewalls stays prohibited.

## 9. Open questions

For the Product Owner. None is answered here.

1. Which text do the old rules get at the end of their comment: the request number, the merged rule's name, a label, or nothing?
2. Does the merged rule carry the old rules' names and comments? The proposal text of the change list carries them; the preview has
   the request number only, as a narrowing does.
3. The action settings of a rule (such as a bandwidth limit) are not in the stored policy. Is the live read enough to compare them,
   or must they be collected first so that the preview can say it?
4. May three or more rules be merged in one job? The planner and its proofs handle them; I5 finds adjacent pairs only.
5. May rules that drop be merged? Today they are refused, as in a narrowing.
6. An accept rule between the old ones that logs differently: is the warning enough, or should it stop the merge?
7. Do the protected sites of the disable jobs warn here as well, although the merged rule keeps the access?
8. When may the disabled old rules be deleted: the 7 days of the first contract, or after the merged rule has shown hits?
9. How is the first real merge done: on test rules that match no traffic, with a rehearsal first, as in version 2, section 6?
10. When the planned rule name is in use, is the next number taken, or does a person decide?
