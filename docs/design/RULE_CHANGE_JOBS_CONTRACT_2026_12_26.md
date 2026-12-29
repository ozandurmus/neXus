# Rule change jobs: execution contract

## Status

`FROZEN -- PO APPROVED 2026-12-26` (poll answer "Evet, girsin"). Authority: `AGENTS.md`, amendment of 2026-12-26;
`PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md` (the record). This contract approves no request: a line of section 7 gets a
gate row only after the Product Owner approved that line. The approved lines and their limits stand in section 3 of the record.
Amended 2026-12-28 (how many rules a job holds; the section at the end).
Amended 2026-12-29 (Palo Alto: uncommitted work no longer stops a job; section 6.1 step 1, and what step 7 calls unchanged):
`PO_DECISION_RECORD_2026_12_29_PAN_PENDING_WORK_DOES_NOT_STOP.md`.
Amended 2026-12-29 (Palo Alto: how the job knows its own configuration lock, and its removal at a stop before the first write;
section 6.1).
Amended 2026-12-29 (Palo Alto: warn, wait for another holder's lock or commit, ask before a full commit; sections 1, 6.1 and
7, line P10): `PO_DECISION_RECORD_2026_12_29_PAN_WAIT_AND_COMMIT_EVERYTHING.md`.

For writing new rules see `RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md` (FROZEN, 2026-12-27). This contract stays FROZEN for
disable, enable again, delete and create again.

Background, not authority: `RULE_CHANGE_JOBS_DESIGN_2026_12_26.md`. Where the two differ, this contract wins.

## 1. Scope

In: disable, enable again, delete, create again of one security rule at a time, on Panorama (device group pre or post rules) and in
a Check Point management domain (access rules), with the partial commit or publish that belongs to it.
Out, refused in code: install and push; shared, NAT and default rules; whole layers, sections, objects; rules that open an inline
layer (delete); the global Check Point domain; a full Panorama commit; direct firewalls; scripts and `mgmt_cli -r true`.
**Amendment 2026-12-29:** a full commit **to Panorama** is in only as P10, on a person's decision after a refused partial
commit (section 6.1). Without that decision it is still refused; push to firewalls stays out.

## 2. Who runs it

- Module and program `change` (`ui2-change`), own claim role and own database role. Job types `rule_change_pan` and
  `rule_change_cp`; no other program claims them and `change` claims nothing else. The `general` fallback never applies.
- Only `ui2-change` contains the class that sends a class 3 rule request. An architecture test holds that fence, as
  `PanConfigSyncFenceTest` does for the configuration sync.
- One job of this kind per manager at a time. Inside a job one request at a time.
- Roles: `security_admin` and `operation_admin` prepare; only `security_admin` approves, runs, decides at a stop and reads rule
  copies. The masked persona reads masked jobs and has no action.

## 3. Switches

Every one is checked before the sign-in, before every rule request and before every commit or publish:
1. environment lock `NEXUS_RULE_CHANGE_ENABLED`, default false, in `ui2-change` and the service;
2. database switch per vendor, default OFF; `security_admin` turns it on with a reason, both administrators may turn it off;
3. write permission per target (manager and device group or domain), default no, set by `security_admin`;
4. write permission of the chosen credential for that manager, default no, set by `security_admin`. Any entry of the store may
   be chosen; without the permission the run is refused.

A switch turned off during a run stops before the next request. A commit or publish that was sent is followed to its end.

## 4. States

| Level | States |
|---|---|
| Job | `DRAFT`, `CHECKED`, `APPROVED`, `RUNNING`, `WAITING_FOR_PERSON`, `DONE`, `STOPPED`, `UNCLEAR`, `CANCELLED` |
| Batch | `PLANNED`, `WRITING`, `PROVING_CANDIDATE`, `COMMITTING`, `PROVING_RUNNING`, `DONE`, `STOPPED`, `UNCLEAR` |
| Rule | `PLANNED`, `SKIPPED`, `INTENT`, `WRITTEN`, `REFUSED`, `UNCLEAR`, `PROVEN`, `TAKEN_BACK` |

- Only `PROVEN` counts as disabled, enabled, deleted or created. `DONE` means no rule is `UNCLEAR`; skipped rules are named.
- `UNCLEAR` never leaves by itself. It blocks every new job on that manager until a `security_admin` settles it with a reason,
  after the read-only comparison Overwatch offers.
- A cancelled job with a sent and unanswered request ends `UNCLEAR`, never `CANCELLED`.

## 5. Approval

The digest covers, in order: action, manager, target, credential reference, settings, the approved request lines, and per rule its
UID, name, layer or owner group and content digest. The person types the number of rules. The approval lives 24 hours, is used
once, and any change ends it. Between 08:00 and 20:00 it carries the business-hours confirmation. A delete within 7 days of the
proven installation of the disable, or without a disable job, needs a reason of 5-500 characters.

## 6. The run

**Ledger first.** Before every request that changes something (lock, rule, commit, publish, discard) one row is committed: job,
batch, rule, request id, SHA-256 of the request without secrets, attempt 1, "may have changed something". No row, no request.
Answer, parsed result and time complete the row. **A changing request is never sent twice.** An answer that is lost, late or not
understood is settled only by a read: the wanted state proves it, everything else is `UNCLEAR` and stops the job.

**Copy first.** Before the first change of a batch every rule of it is stored encrypted: the vendor's full rule, position, nearest
staying neighbours, old text. No copy, no change. One year; read by `security_admin`, each read audited.

### 6.1 Palo Alto batch
1. P1, then P2. Stop if our account has a pending change, the device group has any pending change, or any commit lock or
   configuration lock covers it (a lock of our own account without this job's text counts as foreign).
   **Amendment 2026-12-29** (`PO_DECISION_RECORD_2026_12_29_PAN_PENDING_WORK_DOES_NOT_STOP.md`): pending changes stop
   nothing, neither here nor at step 3, and the change summary is not asked for. The lock stops stay. Step 5 is unchanged.
   At step 7 "the rest unchanged" means: every other rule as the running or the candidate rulebase of step 3 had it.
2. P4 add, with the job's text. Read the locks again: ours must be listed.
3. P3 candidate and running, whole rulebase. A rule whose name, UUID or content digest differs from the approval is `SKIPPED`.
4. Copies. Then per rule ledger, P5 (or P6, P7, P8).
5. P3 candidate once: every written rule as wanted, every other rule byte-equal to step 3, same order. A difference stops the
   job before the commit; the lock stays.
6. P9; its job is read every 5 seconds up to the set time. Only `FIN` and `OK` is success. No job number or no end is `UNCLEAR`.
7. P3 running: every rule proven by UUID, the rest unchanged. Then P4 remove, only our own lock.
8. **Failed commit:** the lock stays, state `WAITING_FOR_PERSON`, one mail. "Commit again" repeats steps 5-7 with a new ledger
   row. "Take back" sends P6 for the written rules (P8 for deleted ones), proves the candidate equals step 3, removes the lock.

**Amendment 2026-12-29, the job's own configuration lock** (Product Owner, after a trial that ended `OUR_LOCK_NOT_LISTED`
with no removal sent). Steps 2 and 5-8 keep their requests; P4 and P2 are unchanged.
- **Ours** is a listed lock whose holder is the job's account and whose comment is the job's lock text. Its place is compared
  only when it can be read: the group's name matches; `shared`, a path that names another group or the name of another group
  of the job does not. No place, or another form, still counts as ours and the session log says so. A lock of another
  holder or with another text is never ours. A foreign lock whose place is a path naming the group covers the group.
- **Not found after the add:** one line in the session log with the number listed, the number of our account, whether a
  place and a comment were given, and element names. No values.
- **Every stop after an accepted add and before the first rule change** sends P4 remove once, whether or not the lock is
  listed, and reads the locks once after it (not on a cancellation). Accepted and no lock of this job listed: the job ends
  `STOPPED` (a cancelled one `CANCELLED`). Otherwise it is `UNCLEAR` and says that a lock may stand. A switch that is off
  sends nothing, as before (section 3). This also replaces "a cancellation leaves the lock" for that part of the run.
- **What Palo Alto's documentation proves** (read 2026-12-29): a Panorama lock is a config or a commit lock with a location
  `Shared`, `Template` or `Device group`, and an optional comment (Panorama Administrator's Guide, "Manage Locks for
  Restricting Configuration Changes"). Removing the lock of one device group takes `&vsys=<DG>` (XML API guide, "Run
  Operational Mode Commands (API)"). The add is shown as `<request><config-lock><add><comment>` without a place, and the
  list as `<show><config-locks><vsys><VSYS></vsys></config-locks></show>` with the empty answer `<config-locks/>`
  (pan.dev, "Use Config Lock" for Ansible; what `vsys` stands for there is not said). `<show><commit-locks/></show>` lists
  commit locks (XML API guide).
- **`UNKNOWN`:** how the add is scoped to a device group; whether the list without `vsys` holds device group locks; the
  elements of a listed entry, and where and in which form it names holder, place and comment. So the documents do not show
  that the add or the list sent here is wrong. The `<vsys>` child in the list is a candidate only: proposed for a later
  trial if the log line shows an empty list, and it needs the command gate and the Product Owner's yes.

**Amendment 2026-12-29, release of the lock an ended job left** (Product Owner: a lock stayed on the manager after a job
was settled and the product had no way to take it away).
- **When:** an ended Palo Alto job (`STOPPED`, settled included, `UNCLEAR`, `CANCELLED`) whose ledger holds, for one of its
  device groups, an accepted lock add with no accepted lock removal after it. Its page then says that the lock may still
  stand and a `security_admin` may release it, with a reason; inside business hours with the confirmation of a comparison.
  The decision is stored and audited like the other decisions. Not while another job of the manager runs or waits.
- **What is sent:** the run signs in with the job's account, reads the configuration locks (P2), sends the removal of 6.1
  (P4) once for the device group and reads the locks once more. No rule request, no commit. A lock of this job that the
  list does not show is removed the same way, without being listed, and the log says so. Nothing is sent while the list
  does not show this job's lock and shows one of the same account on the group with another text, since the removal would
  take that one; an entry without a readable text does not stop it. A lock of another holder is never removed by it.
- **What is recorded:** its own ledger row (the only one an ended job may write) and one of these lines in the session
  log: released, was not there, still listed, not released, or unknown. The job's and its batches' states do not change.
  The decision is taken before anything is sent, so an interrupted release is never sent again by itself.

**Amendment 2026-12-29, warn, wait and ask**
(`PO_DECISION_RECORD_2026_12_29_PAN_WAIT_AND_COMMIT_EVERYTHING.md`).
- **Step 1 and step 2 no longer stop at a lock in the way.** The locks are asked again every 30 seconds, at most for the set
  time of a commit; the job stays `RUNNING` and says what it waits for. Then `STOPPED` with `COMMIT_LOCK_STAYED` or
  `CONFIG_LOCK_STAYED`; a lock of this job is removed as above. A lock that is not this job's is never removed. This
  replaces "Stop if ... any commit lock or configuration lock covers it" of step 1 and the stop after step 2.
- **Before step 5** (also at "Commit again") the commit locks are read once; another holder's is waited for in the same way.
  After the first write a wait that ends leaves the job `WAITING_FOR_PERSON` with our lock.
- **Step 6, queued:** a commit job answered `PEND` waits behind another commit and is shown so; still `PEND` at the end of
  the wait is `UNCLEAR`, `COMMIT_STILL_QUEUED`.
- **Step 6, refused P9:** the commit locks are read once. Another holder's lock: `COMMIT_REFUSED` as before. Else
  `WAITING_FOR_PERSON`, `FULL_COMMIT_NEEDED`, with the number of security rules of the device group not committed at step 3.
  Decisions: P10 ("Commit everything to the manager", reason required, business-hours confirmation, audited), "Commit
  again", or "Stop and take my changes back" (step 8). P10 is followed and proven as P9; refused: `FULL_COMMIT_REFUSED`.

### 6.2 Check Point batch (one domain)
1. C1 login with the job's session name; no earlier session is continued. Stop on a pending change of our session.
2. C2: the layer still belongs to the package; positions and neighbours of the listed rules. Copies.
3. Per rule: C2 read by UID and compare with the approval (`SKIPPED` if different or locked), ledger, C3 (or C4, C5, C6), check
   the answer.
4. C7 publish; its task is read every 2 seconds up to the set time. Only `succeeded` is success. A partial or missing end is
   `UNCLEAR` and stops the job for every domain.
5. C1 logout, new read-only C1 login, C2 per rule: `PROVEN`.
6. Refused rule: skipped by name, the others go on until the "failed in a row" limit. Unclear rule or failed publish: C7
   discard of **our own session only**, then a read that proves nothing was left.

### 6.3 After a restart
`ui2-change` sends nothing that changes. It reads the locks, the candidate and running rules or the task, shows what it found and
waits: `WAITING_FOR_PERSON` if everything is proven, else `UNCLEAR`.

## 7. Requests

Values in `<>` come from the manager's own answer or the approved record, are escaped for their place, and never from the pasted
text. Palo Alto: HTTPS POST to `/api/`, key in the header `X-PAN-KEY`. Check Point: HTTPS POST to `/web_api/<command>`, session id in
`X-chkp-sid`. No redirect is followed. No automatic repeat, except the sign-in on the answer "too many logins" (15, 30, 60 s).

`<RULES>` = `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='<DG>']/<pre|post>-rulebase/security/rules`

| # | Request |
|---|---|
| P1 | `type=keygen` with user and password in the body |
| P2 | `type=op`, `cmd` one of `<show><system><info/></system></show>`, `<check><pending-changes/></check>`, `<show><config><list><change-summary/></list></config></show>`, `<show><config-locks/></show>`, `<show><commit-locks/></show>`, `<show><jobs><id><N></id></jobs></show>` |
| P3 | `type=config`, `action=get` or `action=show`, `xpath=<RULES>` or `<RULES>/entry[@name='<RULE>']` |
| P4 | `type=op`, `vsys=<DG>`, `cmd` = `<request><config-lock><add><comment><JOB></comment></add></config-lock></request>` or `<request><config-lock><remove/></config-lock></request>` |
| P5 | `type=config`, `action=set`, `xpath=<RULES>/entry[@name='<RULE>']`, `element=<disabled>yes</disabled>` and, unless the text does not fit, `<description><TEXT></description>` |
| P6 | the same with `<disabled>no</disabled>` and the old description; a rule that had none gets `action=delete` on its `/description` |
| P7 | `type=config`, `action=delete`, `xpath=<RULES>/entry[@name='<RULE>']` |
| P8 | `type=config`, `action=set`, `xpath=<RULES>/entry[@name='<RULE>']`, `element=<stored content>`; then `action=move`, `where=before` or `after`, `dst=<neighbour>` |
| P9 | `type=commit`, `action=partial`, `cmd=<commit><partial><admin><member><OUR ACCOUNT></member></admin><device-group><member><DG></member></device-group></partial></commit>` |
| P10 | `type=commit`, `cmd=<commit></commit>`: everything to Panorama, only on the decision of 6.1 (amendment 2026-12-29); never `action=all` |
| C1 | `login` `{user, password, domain, read-only, continue-last-session: false, session-name, session-description}`; `logout` `{}`. Note 2026-12-27, measured on the real manager in the first trial: a read-only `login` carries only `user`, `password`, `domain` and `read-only` (the refusal named no field; the Product Owner's working script sends exactly these four). `show-access-rule` answers carry `available-actions`, which depends on the asking session: never part of the content digest; empty `tags` and `service-resource` are not a stored field |
| C2 | `show-access-rule` `{layer, uid, details-level: "full"}`; `show-access-rulebase` `{uid: <LAYER>, limit: 500, offset, details-level: "standard"}`; `show-package` `{name}`; `show-task` `{task-id, details-level: "full"}` |
| C3 | `set-access-rule` `{layer, uid, enabled: false, comments}` |
| C4 | `set-access-rule` `{layer, uid, enabled: true, comments: <old text>}` |
| C5 | `delete-access-rule` `{layer, uid}` |
| C6 | `add-access-rule` `{layer, position: {below or above: <neighbour UID>}, <stored fields>}`. Note 2026-12-27, measured on the real manager in the first trial: a request that repeated every stored field was refused (`generic_err_invalid_parameter`, no field named to us); the same rule without the values the manager puts in by itself (`Any` in vpn, content and time, `Policy Targets`, false, empty, track settings of the type) had been accepted before. Those values are left out; the read after the publish still compares every content field with the copy |
| C7 | `publish` `{}`; `discard` `{}` |

Against the record's section 3: `show-access-rulebase` is named in C2 (the script uses it; the place of a rule comes from it) and the
removal of a description that was not there before in P6. The Product Owner saw the P6 part when he approved it.

Times: sign-in 60 s, read 120 s, change 60 s; commit or publish as set (15-60 min). Class: P1-P3, C1-C2 `CLASS_0_READ`, the rest
`CLASS_3_CONFIGURATION_WRITE`.

## 8. Manager identity

For these jobs the manager's leaf certificate is accepted once by a `security_admin` and pinned. No accepted pin or a different
certificate ends the handshake before a password, key or request is sent. This does not change how collections connect.

## 9. What is shown and kept

`job_live_event` holds typed steps and parsed answers; the ledger holds the digests. Never kept or shown: passwords, API keys,
session ids, raw replies (except the encrypted rule copy). Mails: started, batch committed, waiting for a person, stopped or
unclear, finished; counts and a link only.

## 10. Tests and the way to the first real rule

1. **Simulator.** Both managers are simulated over real HTTPS with locks, pending changes, two accounts, slow and lost answers, and
   state that survives a client crash. The order of requests of the Product Owner's scripts is the reference. The product's
   client talks to it unchanged.
2. **Must be proven there:** lost answer before and after the change; crash at every ledger row; foreign lock; foreign change
   during the lock; name now owned by another UUID; failed, partial and never-ending commit and publish; switch off in the
   middle; certificate changed; account without write right; "take back"; delete of a rule that was enabled again.
3. **Real managers, each step on the Product Owner's word:** three rules made for the test that match no traffic (disable,
   enable, disable, delete, create again), then 10, 100 and 500 real rules. One vendor at a time.
4. Measured in step 3 and recorded here: what a Panorama lock stops; what the partial commit carries; the UUID after P8; the Check
   Point comment limit; publish time at 10, 100, 500; whether the chosen account may write.

## Amendment 2026-12-28: how many rules a job holds

Product Owner, 2026-12-28 (translated): "I never asked for limits on using the screen. If someone wants to disable 10
thousand rules, they will be disabled; a warning is another matter." and "There is no limit. Whatever is wanted."

It applies to disable, enable again, delete and create again.

1. **No size limit of use.** A job takes as many rules as the person asks for. The list of at most 2,000 lines is gone.
2. **Above 2,000 rules the screens warn** on the new job page and at the approval: the number, the time it takes, one approval
   for all of them, and that taking the change back takes as long. A warning turns no button off.
3. **One technical ceiling: 50,000 lines** (`TOO_MANY_LINES`), because a checked list is held whole in the memory of the
   service, the browser and the change program (512 MiB). It is not a rule of use; it moves with that memory.
4. **The sizes 10, 100 and 500** of section 10 name the steps of the first proof on real managers and the sizes at which
   publish time is measured. They do not limit what a person may prepare or approve. Times above the measured sizes, and any
   Check Point time, stay `UNKNOWN`.
5. **Unchanged:** every proof of section 6, the same rule by UID and unchanged since the list, locks, the stop after refused
   rules in a row, the switches, the approval with the typed number, the business hours tick, rules per commit or publish
   (1 to 500), and every limit on writing new rules (contract V2). No new request, gate row or role. No install or push.
