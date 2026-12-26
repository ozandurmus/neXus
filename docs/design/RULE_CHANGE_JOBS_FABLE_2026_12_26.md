<!-- Fable consultation 2026-12-26T13:52:39Z, model claude-fable-5-2; unaltered output -->

# Rule change jobs: architecture and product design (Fable consultation, 2026-12-26)

Status: DRAFT. Review output only. It authorizes no code, no migration, no device command and no write.

Basis: the design brief, `AGENTS.md`, Part W of `POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` (DRAFT), the 2026-12-18, 2026-11-18 and 2026-09-22 decision records, `OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` section 5, `SCRIPT_EXECUTION_CONTRACT.md`, migration `V413`, `PolicyCleanupVendorScript.java`, `PolicySnapshot.Rule` and `ActionClass.java`.

Limits of this review:
- The two scripts are not in the repository. Every statement about them comes from the brief, section 2.
- No device or host was contacted.
- `manager_reads_pause` is not on this branch, so its shape is `UNKNOWN` here.
- All names in the wireframes are synthetic.

## 0. The decisions in short

| Topic | Decision |
|---|---|
| Fit | Rebuild the scripts' method as a native Java job. The scripts stay as the test oracle and the manual fallback. They do not run in the script pod. |
| Placement | Module `change`, pod `ui2-change`, database role `ui2_change`. The menu entry sits in the Operations group. |
| Transport | Palo Alto: XML API. Check Point: management API over HTTPS, not `mgmt_cli` over SSH. |
| Account | One dedicated Overwatch write account per manager, from the credential store. No personal accounts. |
| First version | Disable only, Palo Alto only, with publish/commit, without install/push. |
| Delete | Only as a follow-up of a finished disable job, after 7 days, with its own review and approval. |
| Approval | One `security_admin` for disable and for a follow-up delete. Two persons for a delete with no earlier disable job. |
| After a restart | Reads only, then the job waits paused. A person presses Resume. |
| Speed | About 1 h to 1 h 20 min instead of 2 h 50 min for the measured 3,594 rules (estimate). |

## 1. Fit

### 1.1 Decision: native Java job, staged

The scripts cannot run as they are, for five reasons.

1. `SCRIPT_EXECUTION_CONTRACT.md` 3.2 gives the script pod no credential store, no database and no device path except `nexus-cli`.
2. The 2026-09-22 amendment that allows device writes from a script run excludes class 2 and above. A rule change is class 3.
3. Brief section 5 requires PO approval of each command literal. A free Python program can send any request, so a gate row cannot bind it.
4. The scripts read a spreadsheet, wait for typed prompts and write journal files to a local disk. None of that fits a server job with a live view, pause and resume.
5. Wrapping 4,200 lines of Python and parsing their console output creates a second, weaker state machine around the first one.

The value of the scripts is their method, which 3,594 real rules proved on Palo Alto. The method is kept; the program is replaced.

### 1.2 The staged path

| Stage | What | Writes? |
|---|---|---|
| A | Overwatch prepares and checks the list and exports the input workbook for the existing script. A person runs the script by hand, as today. Overwatch imports the result workbook. | No |
| B | The Java job runs in dry-run against a simulator. Its request sequence is compared with the script's sequence for the same input. | No |
| C | The Java job writes: Palo Alto disable first. | Yes |

Stage B is the bridge to Q1+Q21 of the 2026-12-18 record, which says "using those same scripts". A native job is the same operation but not the same program. I do not reconcile that silently: it is open decision D1, and the new decision record must state it.

### 1.3 Safety steps of the scripts

| # | Step in the scripts | Verdict | Why |
|---|---|---|---|
| 1 | Dry-run by default | Keep | A job is a preview until it is approved. |
| 2 | Person types the number of rules to approve | Keep | Cheap, and proven against a wrong list. |
| 3 | Plan written before the first write | Keep, change form | The plan is the stored job with its digest, not a file. |
| 4 | Journal line before and after every rule | Keep one to one | It becomes the ledger row before sending and the result row after. If the first cannot be stored, nothing is sent. |
| 5 | Match by UID (CP) or name then UUID pin (PAN) | Keep | The write acts on the pinned UID/UUID only. |
| 6 | Outcome words (PLANNED, ALREADY_DISABLED, MANUAL_REVIEW, DUPLICATE, NOT_FOUND, AMBIGUOUS, DESCRIPTION_TOO_LONG, ALREADY_DISABLED_PENDING, ERROR) | Keep | Same closed words, so results compare with the script's workbooks. |
| 7 | Warnings (action not accept/allow, inline layer, shared layer, sharing not provable, child device groups, uncommitted change) | Keep, harden | Each warning class needs its own tick in the review. |
| 8 | Read the rule again just before the write and compare a digest; changed = skipped | Keep | Bulk form on PAN only after proof (section 7). |
| 9 | CP: layer still linked to the package | Keep | |
| 10 | CP: named read-write session per batch | Keep | The name carries the job id. |
| 11 | CP: unclear reply settled by a read; still unclear = discard | Keep | A read is not a repeat. |
| 12 | CP: publish, poll the task; FAILED = discard; UNKNOWN = stop | Keep, change ceiling | Polling continues read-only to 1,800 s before the outcome is called unknown. |
| 13 | PAN: pending-change check, commit-lock check, config lock on the device group | Keep | The lock is also what makes the bulk read safe. |
| 14 | PAN: full re-read at batch start | Keep | |
| 15 | PAN: read back after each set | Change after proof | Bulk read back per batch, per-rule in the pilot batch (section 7). |
| 16 | PAN: admin-scoped partial commit | Keep, harden | Dedicated account, so no person's pending changes ride along. |
| 17 | PAN: prove each rule by UUID in the running config after the commit | Keep one to one | This is the real proof. |
| 18 | PAN: release the lock | Keep | Also after a crash, as its own approved literal. |
| 19 | Campaign text appended to comment/description, old text kept | Keep | Text is a setting. MANUAL_REVIEW uses the job ledger first and the text second. |
| 20 | Wait for a person to declare the install/push | Drop as a gate | 9 of 14 waits were answered in 4-6 s. A declared, unverified wait proves nothing. |
| 21 | New login per batch | Keep | Short sessions; the key never outlives a batch. |
| 22 | Never delete, never install/push | Keep for the disable job | Delete is a separate job kind. Install/push is not in the first version. |
| 23 | Spreadsheet input and result workbook | Change | Paste, file upload or a cleanup-run proposal as input; the result as a report export. |
| 24 | Full scan of all layers before the plan (CP) | Change | The preview comes from the stored policy; the live check reads only the listed rules and their layers. |
| 25 | Personal user name and password | Drop | Credential store reference only. |

## 2. Placement

### 2.1 Module and menu

There is a contradiction to resolve, and I report it rather than reconcile it:
- The PO asked for the screen under Operations.
- The frozen module contract, section 5.1, says every class 3/4 surface sits only in `change`, and that Operations must never host class 3/4 execution buttons or write credentials.

Decision: the feature is the first tenant of the `change` module. Routes are `/m/change/rule-jobs` and `/api/v2/change/rule-jobs*`, and authorization is by `change` entitlement. The menu entry "Rule change jobs" is shown in the Operations menu group. This needs a one-line amendment to the module contract: a menu leaf may be listed in another group while its routes belong to `change` (D2).

### 2.2 One write path

There is one job table and one executor. Three doors lead to it:

1. **Pasted list** (the PO's request): New (+) on the screen.
2. **Policy cleanup run**: an approved stage shows "Open as rule change job". It creates a draft job with the proposal's items already pinned and hands off by a link carrying opaque ids. The cleanup run stays a record: it keeps observing the next complete collection as today, and its `product_module = 'policy'` tables are untouched.
3. **Delete follow-up**: from a finished disable job.

The W0 script text export (`PolicyCleanupVendorScript`) stays for manual trials. Nothing in Policy Manager gets a run button. Part W's tables (`change_dispatch_ledger`, target quarantine, dual kill switch, per-target allowlist) are used as drafted; this feature is their first user, not a second design.

### 2.3 Pod, role, transport

| Item | Decision |
|---|---|
| Pod | `ui2-change`, one replica, `Recreate`, zero replicas until the contract is frozen. Termination grace 900 s. |
| Database role | `ui2_change`: read on jobs, stored snapshots and backup manifests; insert-only on the ledger and events; update on job, batch and item state. |
| Credential | Only `ui2-change` can decrypt the write accounts. This per-pod scoping does not exist yet (Part W gate W-G3) and is a prerequisite. |
| Network | Egress only to the manager API addresses. |
| Palo Alto | Panorama XML API, the transport the reads already use. Key in a header, key generation by POST body, never in a URL. |
| Check Point | Management API over HTTPS (D3). |

Why HTTPS for Check Point:
- The scripts proved this path.
- One session carries login, changes, publish and discard.
- Changes are attributed to a named administrator, not to local root.
- No process is spawned on the manager per call. The fork storm postmortem makes that weigh heavily.

Its cost: the repository has no Check Point HTTPS client today (a search for `web_api` in `ui2` finds nothing). It is a new transport with its own gate dossier, trust setup and network path. Whether the manager's API is reachable from the cluster is `UNKNOWN` (Part W `U-CP-1`) and is measured in slice S2.

Trust: the write account's credential must not go to an unverified endpoint. The 2026-09-21 record removed Palo Alto certificate verification for this deployment. For the write path I recommend at least a pinned certificate fingerprint on both vendors. This is a gap for the decision record to state.

## 3. Job model

### 3.1 Records

- `rule_change_job`: kind (DISABLE, DELETE, RE_ENABLE), vendor, manager, container (domain or device group), policy (package or rulebase phase), settings, digest, parent job, state.
- `rule_change_item`: one per input line; input text kind, pinned UID/UUID, layer, rule digest, resolution word, execution state.
- `rule_change_batch`: number, state, session or commit job reference, timings.
- `rule_change_event`: the append-only lines of the live view.
- `change_dispatch_ledger`: the row written before each sending.

### 3.2 States

Job:

```
DRAFT -> PREVIEWED -> LIVE_CHECKED -> APPROVED -> RUNNING -> COMPLETED
                                         |           |-> COMPLETED_WITH_SKIPS
                                         |           |-> PAUSED -> RUNNING
                                         |           |-> STOPPED (after this batch)
                                         |           |-> RECOVERING -> PAUSED
                                         |           |-> FAILED_NO_CHANGE_LEFT
                                         |           |-> OUTCOME_UNKNOWN -> RECONCILED
                                         |-> APPROVAL_EXPIRED
DRAFT / PREVIEWED / LIVE_CHECKED -> CANCELLED
```

Batch: `PLANNED -> PRECHECK -> WRITING -> COMMITTING -> VERIFYING -> COMMITTED`, or `DISCARDED`, `COMMIT_FAILED`, `OUTCOME_UNKNOWN`.

Rule, in two parts:
- Resolution (before approval): the script words of table 1.3 row 6, plus `EXCLUDED_BY_USER` and `NUMBER_MOVED`.
- Execution: `PENDING -> CHECKED -> WRITTEN -> COMMITTED -> PROVEN`, or `SKIPPED_CHANGED`, `SKIPPED_GONE`, `FAILED`, `NEEDS_DECISION`, `DISCARDED`.

`PROVEN` means the rule was read by UID/UUID from the published or running policy after the commit and shows the wanted state. Only `PROVEN` counts as done.

### 3.3 List input

One line is one rule. The kind is detected per line:

| Line looks like | Read as | Rule |
|---|---|---|
| UID/UUID pattern | UID | Exact match inside the chosen policy. |
| `#12` or a bare integer | Number | See below. |
| Anything else, or `name:...` | Name | Exact match. Check Point names can repeat or be empty: more than one match is `AMBIGUOUS`. |

A name made only of digits must be written `name:123`; otherwise it is read as a number.

How a number is made safe:

1. A number is input only. It is never stored as identity and never sent to a manager.
2. It is resolved once, against one named stored snapshot, inside one named layer (CP) or one rulebase phase (PAN, pre or post). The snapshot time is shown beside the result.
3. The resolved rule is pinned by UID/UUID at once. The review shows number, name and UID together with a "by number" badge.
4. If the snapshot is older than 24 h, or the live check shows the policy changed since the snapshot, all number lines are resolved again against a fresh collection. A line that now lands on a different rule becomes `NUMBER_MOVED` and is left out until the person ticks it again.
5. Optional stronger form: `12, <name>` on one line. Both must point to the same rule.

### 3.4 Preview and live check

- **Preview (stored policy, no device contact).** Resolves the list, shows the rules, the outcome words and the warnings. It also shows what the script could not: sharing of a layer across all stored packages of the domain, and whether the rule's hit count rose since the list was made.
- **Live check (read-only on the manager).** For each planned rule: read it by UID, compare with the stored rule, and check locks, pending changes and that the layer is still linked. A difference marks the item `SKIPPED_CHANGED` before approval, so the person sees it. Each read is a class 0 gate literal the PO approves.

### 3.5 What approval binds

Approval binds one digest over:
- vendor, manager, container, policy and action;
- the ordered items (UID/UUID, layer, rule digest);
- every setting of section 5;
- the set of approved command literals;
- the credential reference;
- the pinned backup.

The approver types the number of rules. The approval is valid 24 h. Any change to list or settings makes a new digest and needs a new approval. Lowering the batch size while paused is allowed; raising it is not. In the measured night the person raised it from 100 to 500 mid-run; in Overwatch that is a new approval.

### 3.6 Stop, restart, deploy

- **Pause / stop after this batch**: the current batch finishes with its commit and proof, then the job waits or ends.
- **Stop now**: the current rule finishes and no new rule starts. The rules already written in this batch are committed and proven as a shorter batch. They are approved content, and written-but-uncommitted changes on a shared Palo Alto candidate are the worst state to leave behind.
- **Deploy**: `ui2-change` is its own pod, so other deploys do not touch a running job. A deploy of `ui2-change` itself is held while a job is in `WRITING` or `COMMITTING`; the grace period covers one commit.
- **Hard restart**: the job enters `RECOVERING` and only reads. For each item of the open batch it reads the rule and sets `WRITTEN` or `PENDING`. It then goes to `PAUSED`, and a person presses Resume (D10). Two cases do not allow Resume:
  - A ledger row "sent" without a result for a **rule write**: the read settles what happened. If the change is not there, the item becomes `NEEDS_DECISION`; a person may tick "send again". It is never resent on its own.
  - A ledger row "sent" without a result for a **publish or commit**: outcome unknown (3.7).
- **Orphaned state after a crash**: a Check Point session with unpublished changes, or a Palo Alto config lock held by the Overwatch account. The job shows it and offers the approved clean-up literal (discard that session, release that lock). Whether Check Point can discard another session of the same administrator by its id is `UNKNOWN` and needs vendor documentation before the contract freezes.

### 3.7 Outcome unknown

It applies when a publish or commit was sent and one of these holds: no task or job id came back, the connection dropped before the reply, or polling passed 1,800 s.

Then:
1. The batch and the job go to `OUTCOME_UNKNOWN`. Nothing is retried and nothing is rolled back.
2. The container (domain or device group) is quarantined for further Overwatch writes. Gateways are not quarantined, because this version installs nothing.
3. A masked mail goes out on `operations_change`.
4. Overwatch keeps reading: the task or job by id if known, and each rule of the batch by UID/UUID. The screen shows what the reads prove ("492 of 500 proven disabled in running").
5. Only a `security_admin` closes it, with a reason. The reads are a proposal, never the decision.

A failed commit on Palo Alto is not unknown but is just as final for the job: the changes stay in the candidate, so no further batch may commit. The job stops and shows the candidate changes for a human decision.

## 4. Screen

### 4.1 Job list

```
Operations > Rule change jobs                                        [ + New ]
Filter: [All vendors v] [All states v] [Search name]

Name                 Vendor  Scope                 Action   Rules   State                 Started
cleanup-dec-w4       PAN     DG-ALFA-03 / pre      Disable  1,240   RUNNING  batch 2/4    26.12 01:04
cleanup-dec-w3       PAN     DG-ALFA-03 / pre      Disable    500   COMPLETED   498/2     25.12 23:10
  -> delete follow-up ready on 02.01 (7 days)                                  [ Open ]
dom2-unused          CP      DOM-BRAVO / PKG-02    Disable    351   PREVIEWED             -
```

### 4.2 New dialog

```
Step 1 of 4  What                Name [cleanup-dec-w4      ]  Action (o) Disable  ( ) Delete: only as follow-up
Step 2 of 4  Where               Vendor (o) Palo Alto ( ) Check Point
                                 Manager [PANO-01 v]  Device group [DG-ALFA-03 v]  Rulebase (o) pre ( ) post
                                 Stored policy: collected 25.12 22:40, complete      [ Collect again ]
Step 3 of 4  List                Paste one per line: UID, name or #number   [ or upload a file ]
                                 +--------------------------------------+
                                 | rule-0142                            |
                                 | #57                                  |
                                 | 6f1c...-uuid                         |
                                 +--------------------------------------+
                                 3 lines: 1 name, 1 number, 1 UID                    [ Check list ]
Step 4 of 4  Settings            (table of section 5, each with default and range)   [ Preview ]
```

### 4.3 Review table

```
cleanup-dec-w4   PAN  DG-ALFA-03 / pre   Disable        Stored policy 25.12 22:40 | Live check 26.12 00:58 OK

Will change 1,240 | Already disabled 31 | Manual review 10 | Too long 5 | Not found 2 | Ambiguous 1
Warnings: [x] action is not allow (12)  [ ] child device groups affected (40)  [ ] pending change on rule (0)

 #    Input        Rule name     UID      Now       Hits (stored)  Outcome          Warning
 57   #57 (number) rule-0057     6f1c..   enabled   0              PLANNED          by number
 142  rule-0142    rule-0142     a93e..   enabled   0              PLANNED          -
 -    rule-0999    -             -        -         -              NOT_FOUND        in parent group DG-ROOT
 ...
This job will: write 1,240 rules in 4 batches (10 + 500 + 500 + 230), commit 4 times as account
"overwatch-change", push nothing. Backup: Panorama config of 25.12 02:00 (23 h old).

Type the number of rules to approve: [ 1240 ]            [ Export plan ]  [ Approve and start ]
```

### 4.4 Live view

One line is one event: a step the job took or an answer it got. It is not a raw request or response.

```
cleanup-dec-w4   RUNNING   batch 2 of 4   rule 137 of 500   1.1 s/rule   about 9 min to commit
[ Pause after this batch ]  [ Stop now ]                                   connection: live

01:04:10  batch 2  login ok, no pending changes, no commit lock
01:04:11  batch 2  config lock taken on DG-ALFA-03
01:04:14  batch 2  rulebase read, 500 of 500 rules unchanged
01:04:15  > set rule-0201 (a12f..) disabled=yes, description +marker
01:04:16  < success  0.9 s
01:04:16  > set rule-0202 (77b0..) disabled=yes, description +marker
01:04:17  < success  1.0 s
01:04:17  ! rule-0203 (c4d1..) changed since approval: skipped
...
01:13:40  commit (partial, account overwatch-change, DG-ALFA-03) sent, job 4812
01:13:43  commit job 4812  15 %
01:15:10  commit job 4812  finished OK  90 s
01:15:18  running config read: 499 of 499 proven disabled
01:15:18  config lock released
```

- **Storage**: `ui2-change` writes each event as a row with structured fields (kind, item id, code, duration). The text is built at read time, so masking is a projection and not a stored string.
- **Stream**: the browser asks `GET .../events?after=<seq>` once a second while the job runs. I pick cursor polling over a push stream for the first version: it resumes without gaps, needs no new infrastructure, and at about one rule per second it reads as live. The view is output only; it has no input field.
- **Content**: the vendor's answer is reduced to status, code and a bounded message. Raw responses are not kept. Keys, session ids and passwords never reach an event.
- **Masking**: `aiview` sees pseudonyms for rule, group and manager names and codes instead of vendor message text. It has no button that creates, approves, runs, pauses or reconciles (D12).
- **Lost connection**: the job runs on the server and does not depend on the browser. The header shows "connection lost, the job continues, reconnecting". On return the view fetches from the last sequence number, so no line is missing. Closing the tab changes nothing.
- **Heartbeat**: during a commit a line appears at least every 15 s, so the person never has to wonder whether it still works.

### 4.5 Results and delete follow-up

```
cleanup-dec-w3   COMPLETED_WITH_SKIPS   25.12 23:10 - 23:31
Proven disabled 498 | Skipped (changed) 2 | Failed 0      Commits 2 (89 s, 90 s)     Push: not done by Overwatch
[ Report PDF/XLSX ]  [ Log ]  [ Rule copies (security_admin) ]  [ Re-enable these rules... ]

Delete follow-up
  Ready on 02.01 (7 days after the collection that saw the rules disabled).
  Today: 498 still disabled and unchanged | 0 enabled again | 0 changed
  [ Prepare delete of 498 rules ]   -> opens the review with the same list; needs approval
```

"One click" opens the delete review with the same list, already resolved. The delete still needs the typed count and an approval. It leaves out, and names, every rule that was enabled again or changed since the disable.

### 4.6 Notifications

- Mail on `operations_change`: started, finished, stopped, outcome unknown, delete follow-up ready. Opaque ids, counts and a link only.
- In the product: the job row and the Jobs screen.
- "Install/push pending for this policy" as a badge, from the existing read-only install status.

## 5. Settings editable before the run

| Setting | Default | Range | Reason for the limit |
|---|---|---|---|
| Pilot batch (first batch) | 10 | 0-50 | A small first commit proves the path. It costs one commit (90-240 s measured). |
| Batch size, PAN | 500 | 1-500 | Commit time did not depend on size. 500 is the script's maximum and the largest size measured. |
| Batch size, CP | 100 | 1-100 | Script maximum. There are no run journals, so it is not raised before a measurement. |
| Comment text | `Disabled by Overwatch job {job} {date}` | 10-200 characters, printable, must contain `{job}` | The job id makes the rule traceable. PAN description limit is 1,024 in total; a rule that would pass it is skipped. |
| Comment position | Append, keep old text | fixed | The old text is evidence. |
| Between batches | Continue | Continue / pause for a person | A declared wait proved nothing in the measured runs. |
| Stop after consecutive failures | 5 | 1-50 | A systematic fault must not run through a whole batch. |
| Stop when skipped share exceeds | 20 % of a batch | 5-100 % | Many changed rules mean the list is stale. |
| Minimum pause between writes | 0 ms | 0-2,000 ms | Lets the person spare a loaded manager. |
| Task/job poll interval | 3 s | 2-10 s | Script value. Faster adds load, slower hides progress. |
| Commit/publish wait before "long" warning | 600 s | 300-1,200 s | Script value. Measured maximum was 336 s. |
| Commit/publish wait before outcome unknown | 1,800 s | 900-3,600 s | Polling is reading, so waiting longer is safe. |
| Stored policy age for number input | 24 h | 1-72 h | Numbers move with every edit. |
| Manager backup age | 24 h | 1-168 h | Must be older than the job and recent enough to be useful. |
| Approval validity | 24 h | 1-72 h | An approval must not outlive the state it saw. |
| Delete wait after disable | 7 days | 1-90 days | The 2026-12-18 record, Q5. |
| Start | Now | Now / not before a time, with the person present | No unattended start in this version. |
| Warning classes included | none ticked | per class | Each risk is accepted by name. |

Not editable: skip a changed rule, never retry, never roll back on its own, one job per container at a time, the account, the commit scope.

## 6. Backup and undo

Three layers, all recorded on the job before the first write:

| Layer | What | Use |
|---|---|---|
| Per rule copy | The full rule as read just before the write, encrypted in the artefact store, `security_admin` only. | Exact re-enable; rebuild after a delete. |
| Manager backup | A Recovery artefact of the manager, not older than the setting. If none exists, the job links to Recovery; it never starts a manager backup itself. | Last resort, restored by a person. |
| Revision | CP: the published session before and after each publish. PAN: the commit job id and config version before and after. | Proof of what changed when; a manual revert by an administrator. |

The per rule copy is a retained vendor response. The raw-evidence law allows that only when a contract authorizes it and defines its privacy handling. The frozen contract must do so (D9).

What undo means:

| | Check Point | Palo Alto |
|---|---|---|
| Undo a disable | A `RE_ENABLE` job on the same list: `enabled` back to true and the comment back to the stored text, then publish. Only for rules still exactly as the job left them. | The same: `disabled` back to no, description back, partial commit. |
| Undo a delete | Not a true undo. The rule can be created again from the copy at its old place, but it gets a new UID and loses its hit history (`U-CP-6`, `UNKNOWN`). | Created again from the stored rule and moved back. Whether the UUID survives is `UNKNOWN` (`U-PAN-3`). |
| Revert the manager to a revision | Not offered. It reverts every administrator's work. | Not offered, same reason. |

Consequences:
- Re-enable is a normal job with its own approval. It is never automatic.
- Delete has no undo button in its first version. The result page offers the stored copies and a "create again" plan as a document.
- This is why delete runs only after a disable that stood for 7 days.

## 7. Speed

### 7.1 What the measurements say

- Total 10,202 s (2 h 50 min) for 3,594 rules: 2.8 s per rule all in.
- Writes 5,733 s (56 %), about 1.6 s per rule. Commits 4,469 s (44 %), about 154 s each.
- Commit time followed the hour, not the batch size: about 235 s before midnight, about 90 s after 00:50.

### 7.2 Speed-ups

| # | Speed-up | Expected gain | Risk | Proof needed before use |
|---|---|---|---|---|
| 1 | Batch 500 from the start (plus the pilot): 9 commits instead of 29 | About 3,000 s, 30 % of the total | A failed commit leaves up to 500 changes in the candidate | Already measured twice at 500 (89 s, 90 s). None further. |
| 2 | Start after the busy hour (after 01:00) | About 145 s per commit; with 9 commits about 1,300 s against the pre-midnight rate | None | One week of read-only commit-duration samples to confirm the pattern and find its cause. |
| 3 | PAN: drop the read before each rule; use the full re-read at batch start under the config lock | 0.3-0.4 s per rule, about 1,100-1,400 s | If the lock does not block every other change to these rules, a change could be missed | Vendor documentation on what the config lock blocks, plus a test: a second account tries an edit during the lock. |
| 4 | PAN: one bulk read back per batch instead of one per rule | `UNKNOWN`; the journals give set and read back together (1.0-1.4 s). If the read back costs what the read before costs, about 1,100-1,400 s | A systematic fault is seen at the end of the batch, not at once | From the existing journals: how often a read back disagreed with a success reply (expected: never). Per-rule read back stays in the pilot batch and for the first 10 rules of each batch. |
| 5 | One kept-open connection for all calls of a batch | `UNKNOWN`, likely 0.1-0.3 s per rule if the script opens a connection per call | None | Measure in the read-only slice S2. |
| 6 | Preview from the stored policy instead of a full live scan | Minutes at the start of every job, most on Check Point | The stored policy can be stale | The live check of the listed rules covers it. |
| 7 | PAN: several rule changes in one request | Possibly large | All-or-nothing behaviour; which rule failed is unclear | Vendor documentation that the request form exists and how errors are reported. Not before that. Not in the first versions. |
| 8 | No declared-push wait between batches | 14 waits removed | None; the wait proved nothing | None. |

Estimate for the same 3,594 rules with 1-4: about 1 h to 1 h 20 min. It is an estimate until measured.

For Check Point there are no journals. Nothing is tuned there before the first measured runs; 2 and 6 apply from the start.

### 7.3 What must not be made parallel

- Writes inside one device group or one domain session.
- Two commits on one Panorama, or two publishes in one domain.
- Two jobs on the same container, or two write jobs on the same manager.
- A job and an install/push of the same policy.
- On the Check Point multi-domain manager: more than one write session at a time, until a measurement says otherwise.

Allowed in parallel: one Palo Alto job and one Check Point job, because they are separate systems.

When the manager reads pause is on, a job does not start and a running job stops after its batch.

## 8. Roles and approval

| Action | Who | Why |
|---|---|---|
| Prepare a job (list, preview, live check) | `security_admin`, `operation_admin` | Reads only. |
| Approve and start a disable | One `security_admin`, alone | Q1+Q21 says "the PO or any `security_admin`"; Part W M4 says the same. A disable is reversible. |
| Approve and start a delete as follow-up | One `security_admin`, alone | Gated by a proven disable, 7 days and stored copies. |
| Approve a delete with no earlier disable job | Two persons, approver is not the requester | Not reversible and no waiting period. |
| Publish / commit | No separate approval | It is part of the job. The review says how many and in which scope. |
| Pause, stop | `security_admin`, `operation_admin` | Stopping is always the safe direction. |
| Kill switch off | Any of the above | Same. |
| Kill switch on, per-target allowlist, reconcile an unknown outcome | `security_admin` | |
| `aiview` | Masked read of list and live view; nothing else | Brief section 4. |

Install/push is not in the first version, for four reasons:
1. The scripts never did it, so no manual trial exists for it and Q1+Q21 is not met.
2. It is class 4 and changes traffic on gateways. A disable committed on the manager changes nothing until it is pushed.
3. Its vendor semantics are still `UNKNOWN` (`U-CP-4`, `U-PAN-5`).
4. A person doing the push at a chosen time is a useful second look at a large change.

The first version shows the push state read-only.

## 9. Delivery slices

| Slice | Content | Device contact | Before the decision record? |
|---|---|---|---|
| S0 | Screen, New dialog, list parsing, preview from the stored policy, review table, plan export as the script's input workbook, import of a script result workbook | None | Yes |
| S1 | Live event view, shipped first for an existing read-only job type | None new | Yes |
| S2 | Live check: the read-only literals, each PO-approved; reachability and timing of the Check Point HTTPS API | Reads only | Yes (command gate approvals only) |
| S3 | Decision record, frozen contract, `ui2-change` pod at zero writes, database role, per-pod credential scoping, kill switches off, executor against a simulator, sequence compared with the scripts | None | The record is this slice |
| S4 | Palo Alto disable: pilot on test rules, then real lists | Writes | No |
| S5 | Re-enable job (Palo Alto) | Writes | No |
| S6 | Check Point disable | Writes | No |
| S7 | Delete follow-up, Palo Alto then Check Point | Writes | No |
| S8 | Hand-off from Policy cleanup runs | - | No |
| S9 | Speed-ups 3 and 4 after their proofs | - | No |
| S10 | Install/push | Writes, class 4 | Own decision record |

S0 is the smallest useful slice. It removes hand-made spreadsheets today, catches wrong numbers and names before a script runs, and gives every manual run a record that the delete follow-up can use later.

Palo Alto comes first because the only run evidence is for Palo Alto (24 runs). For Check Point there are no journals; the Q1 trial is not evidenced until journals are provided or a new manual run is observed.

Testing on a real manager without risk:

1. The PO creates three test rules at the bottom of one low-importance device group. Each matches nothing (a source address used nowhere) and carries a clear test name.
2. Job 1: disable one test rule, commit, no push. Nothing reaches a gateway. Check: ledger, live view, proof by UUID, lock released, commit scope held only this change.
3. Job 2: re-enable it. Job 3: all three, with a stop in the middle. Job 4: one rule changed by hand between approval and run; it must be skipped.
4. A commit started while a second account holds a pending change in another group: the job must refuse.
5. Then 10 real rules, then 100, then 500.
6. Outcome unknown is tested only against the simulator, never forced on a real manager.
7. Check Point follows the same ladder in one domain, after S2 has shown the API path.

## 10. Open decisions for the PO

**D1. May the Overwatch job be a Java rebuild of the scripts' method, instead of running the script files themselves?** Recommendation: yes, with the sequence comparison of slice S3 as proof of "same operation".
- Pros: every command is a gated literal; live view, pause and resume are built in; no credential ever enters a script process.
- Cons: it departs from the wording "those same scripts" of Q1+Q21; it is more work than a wrapper; a rebuild can introduce its own faults.

**D2. May the menu entry sit under Operations while the screen belongs to the Change module?** Recommendation: yes, with a one-line amendment of the module contract.
- Pros: the user finds it where the PO asked; the single write boundary of the frozen contract holds; write rights stay separate from Operations rights.
- Cons: a frozen contract must be amended; menu group and owning module differ, which needs explaining once; a role with Operations but without Change sees no entry.

**D3. Check Point over the HTTPS management API instead of `mgmt_cli` over SSH?** Recommendation: HTTPS.
- Pros: the path the script used; no process started on the manager per call; changes carry a named administrator instead of root.
- Cons: a new transport to build and gate; reachability from the cluster is not yet measured; a second way to reach the same manager exists beside the SSH reads.

**D4. One dedicated Overwatch write account per manager instead of each person's own account?** Recommendation: dedicated account; the person's Overwatch identity and the job id go into the session name or commit description.
- Pros: the Palo Alto partial commit can never carry a person's unrelated pending changes; one credential to protect and rotate; manager logs show clearly what Overwatch did.
- Cons: the manager's own log names the account, not the person; a powerful shared account exists; the firewall team must create and maintain it.

**D5. First version without install/push?** Recommendation: yes.
- Pros: no gateway traffic can change through Overwatch; matches what was trialled by hand; open vendor questions do not block the start.
- Cons: a job is not finished end to end inside Overwatch; a forgotten push leaves disabled rules still enforced; the person needs the vendor console for the last step.

**D6. One `security_admin` alone for disable, and for delete only as a follow-up; two persons for a delete with no earlier disable?** Recommendation: yes.
- Pros: night work is not blocked by a missing second person; the irreversible case gets a second look; it matches M4 and Q1+Q21.
- Cons: one compromised or mistaken admin can disable many rules; two rules to explain; differs from the four-eyes rule of static routes.

**D7. Delete follow-up: one click opens the review and one approval starts it; no automatic delete after 7 days?** Recommendation: yes. Q6 of 2026-12-18 says "delete automatically after 7 days"; that record authorized no device write, so this needs a fresh answer.
- Pros: a person sees which rules were enabled again before anything is deleted; no unattended irreversible write; the list is not pasted again.
- Cons: not the "automatic" of Q6; one more approval per job; deletes wait for a person.

**D8. Accept rule numbers as input, with the safeguards of 3.3?** Recommendation: yes.
- Pros: people work with numbers from the console and from tickets; the number is never sent to a manager; a moved number is caught and shown.
- Cons: the most error-prone input kind; needs a fresh collection when the policy changed; numbers differ by layer and rulebase phase and the person must choose correctly.

**D9. Keep an encrypted full copy of every changed rule, for one year by default?** Recommendation: yes.
- Pros: exact re-enable and a rebuild after delete become possible; evidence of what the rule was; the PO asked for a backup of every operation.
- Cons: retained vendor content needs its own privacy rule in the contract; storage and key handling; a second place where rule content lives.

**D10. After a restart the job never continues writing on its own; a person presses Resume?** Recommendation: yes.
- Pros: nothing is written without a person seeing the state after a failure; no risk of a repeated write; simple to reason about.
- Cons: a night job can stand still until someone looks; an extra click; a deploy at the wrong time delays the job.

**D11. No wait for a declared push between batches by default?** Recommendation: yes.
- Pros: faster; removes a step that was skipped 9 times in 14; fewer prompts at night.
- Cons: several batches can pile up unpushed; a problem first seen at push time appears later; differs from the script's habit.

**D12. May `aiview` see the job list and live view masked?** Recommendation: yes, read only. Part W (DRAFT) gave it no access to Change at all.
- Pros: agents can verify the screen as the constitution requires; no real names shown; no write control exists for it.
- Cons: widens the Part W draft; a masked view of a write module must be tested for leaks; vendor message text must be withheld from it.

**D13. Palo Alto first, Check Point after its own evidence?** Recommendation: yes.
- Pros: 24 measured runs exist for Palo Alto; the transport already exists; Check Point gets time for the HTTPS measurement.
- Cons: Check Point lists (351 and 1,636 rules) wait; two vendors arrive at different times; the earlier leaning in the 2026-11-24 record was Check Point first.

## 11. What I would refuse to build, and errors and gaps

### 11.1 Refused

1. Running the old delete scripts in any form, or any action on "all disabled" or "all expired" rules.
2. An unscoped commit on Panorama.
3. Running the scripts in the script pod with a write credential.
4. Check Point writes through `mgmt_cli -r true`.
5. A command box or interactive shell in the live view.
6. Automatic retry of an unclear write, automatic rollback, automatic resume after a restart.
7. An unattended scheduled write job in this version.
8. Personal accounts or any password typed into the screen.
9. A stored session id or API key, or one shown in an event.
10. A number sent to a manager as identity.
11. Deleting a Check Point rule that calls an inline layer or sits in a layer shared with other packages, in the first delete version.
12. Raising the batch size during a run without a new approval.
13. Install/push without its own decision record.

### 11.2 Errors and gaps in the scripts (as the brief describes them)

1. **The push wait is not a check.** 9 of 14 were passed in 4-6 s.
2. **The partial commit is scoped to the account, not the job.** With a personal account, that person's earlier pending changes are committed too. The script states this itself.
3. **Another admin's delete, add or move in the same rulebase may ride along.** The config lock narrows this for the batch time only.
4. **A failed commit leaves the candidate changed.** Whether the script then stops for good is not stated. The job must stop.
5. **A crash leaves a config lock or an open session behind.** No clean-up is described.
6. **MANUAL_REVIEW depends on a comment text** that anyone can edit. The job ledger is the better source.
7. **Palo Alto matches by name first.** A rule owned by a parent group reads as NOT_FOUND with no hint.
8. **The digest "of all fields"**: if it includes hit counts or other moving fields, every busy rule looks changed; if it excludes the last-modified field, a quiet edit can be missed. The field list must be written down.
9. **No hit check at run time is described.** A rule may have begun to match traffic since the list was made.
10. **Check Point "sharing not provable"** when other packages were not scanned. Overwatch has all stored packages of the domain and can close this.
11. **The 600 s publish timeout** has no Check Point measurement behind it.
12. **Journals and workbooks sit on a personal machine** with rule names, next to personal credentials.
13. **The batch size was changed mid-run.** Fine for a person at a console; in a product it must be approved.

### 11.3 Gaps in the brief

1. "Under Operations" contradicts the frozen module contract (D2).
2. "Those same scripts" contradicts a native job (D1).
3. Per-pod credential scoping, the `ui2_change` role and the pod do not exist yet. They are Part W gate W-G3 and block the first write.
4. The new decision record must say which of the Part W gates `W-G1..W-G10` this feature meets, replaces or still waits for. The 2026-12-18 record requires all of them. Their current status is `UNKNOWN` to me.
5. The brief names no Check Point run evidence. Without it the Q1 condition holds for Palo Alto only.
6. Certificate verification is off for Palo Alto in this deployment. The brief is silent on trust for a write credential.
7. The 2026-12-18 record, Q13, refused a provenance line on the device for merges. The campaign text is the same kind of line. The PO should confirm it for these jobs.
8. Q5 counts the 7 days from the collection that saw the change, not from the job's end. The follow-up date depends on a complete collection after the job; the job should trigger one.
9. The brief asks for a "backup" without saying which kind. Section 6 picks three.
10. The live view needs a stream the product does not have yet. It is a slice of its own (S1).
11. `manager_reads_pause` is not on this branch. How a write job obeys it must be fixed once it lands.
12. Business-hours acknowledgement applies to device calls today. The contract should say whether a job crossing 08:00 stops after its batch. I recommend it does.


<!-- stderr -->
Warning: no stdin data received in 3s, proceeding without it. If piping from a slow command, redirect stdin explicitly: < /dev/null to skip, or wait longer.
