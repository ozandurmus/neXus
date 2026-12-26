# Rule change jobs: joint design

**Status:** `DRAFT`. It authorizes no device command and no write. The parts that write nothing (section 9, S0 and S1) may be
built under the Product Owner's request of 2026-12-26. Every write waits for the ratified record
`PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md`, a frozen contract and the approval of each command.

Sources: architecture `RULE_CHANGE_JOBS_FABLE_2026_12_26.md` (Fable 5.2, unaltered); council of five seats
`RULE_CHANGE_JOBS_COUNCIL_2026_12_26.md`; brief `RULE_CHANGE_JOBS_DESIGN_BRIEF_2026_12_26.md`; the Product Owner's answers of
2026-12-26. Where they differ, the Product Owner's answer wins; section 10 lists the dissent that stays open.

## 1. What it is

Operations gets a screen "Rule changes". A person pastes rule UIDs or names, Overwatch finds the policy, checks every rule, shows
the result, and after one approval disables or deletes the rules on Panorama or on the Check Point multi-domain manager. Every
step is shown live. A finished disable job has one button that deletes the same rules.

## 2. Decisions of the Product Owner (2026-12-26)

| # | Topic | Decision |
|---|---|---|
| 1 | Method | Rebuilt inside Overwatch with the steps and checks of his scripts. The scripts are the reference for tests, they do not run in the product. |
| 2 | Scope | Disable **and** delete, Palo Alto **and** Check Point, tried on small rule groups first. |
| 3 | Finding the policy | Automatic, from the UID or the name. |
| 4 | Delete time | 7 days after the disable by default. An administrator may delete earlier with a written reason. |
| 5 | Rules per commit or publish | 500 by default on both vendors, changeable per job. |
| 6 | Install and push | Not in this feature now. Own design, backlog P2 (`policy_install_p2_p4`). |
| 7 | Approval | One `security_admin` is enough, for disable and for delete. |
| 8 | Account | Any account of the credential store may be chosen. The reading account for now; a script account follows and is then used. |
| 9 | Risky rules | Left out at first; they join only when the person ticks their class. |
| 10 | Speed | Read all rules once under the lock, prove all rules once before the commit. |
| 11 | Failed commit | The lock stays, the job stops, a mail goes out, the person chooses "commit again" or "take back". |
| 12 | Description too long | Disable without the text. |
| 13 | Rule copies | Full copy of every rule, encrypted, one year, `security_admin` only. |
| 14 | Manager identity | The certificate is accepted once by a person and pinned for these jobs. A change stops the job before the password is sent. |

## 3. Finding the policy from the list

Measured on the stored policies on 2026-12-26 (110 policies, 128,519 rules) with the Product Owner's three real lists, without
using their policy column:

| List | Lines | Found | Result |
|---|---|---|---|
| Check Point, UID | 1,636 | 1,636 | each in exactly one policy, all equal to the stated one |
| Check Point, UID | 351 | 351 | each in exactly one policy, all equal to the stated one |
| Palo Alto, name | 196 | 196 | 33 names exist once; 163 exist in several device groups. Only one device group holds all 196 (the next holds 146), and it is the stated one |

Rules that follow:
- **UID or UUID is the best input for both vendors.** Every one of the 45,230 stored Palo Alto rule rows and 83,289 Check Point
  rule rows has one. A Palo Alto rule of a parent group is seen from every child group with the same UUID; the owner is the
  group named as the rule's source, and only the owner is written to.
- **Check Point names are not enough**: 77,233 of 83,289 rows have no name.
- **A list of names is decided as a whole.** The device group that holds every name is proposed. If none holds all, or more than
  one does, the screen shows the candidates with their counts and the person chooses. A name is never matched by guess.
- **One list may hold rules of several policies.** The job splits into one part per policy; parts run one after another.
- **A line of digits is a name first.** 9,703 stored Palo Alto rules have a name made only of digits. A rule number is
  accepted only as `#12`, only after the policy is chosen, and is pinned to the UID on the review screen. (This replaces section
  3.3 of the Fable document, which reads a bare integer as a number.)
- A layer shared by several packages (175 Check Point UIDs) shows every package it changes.
- The answer comes from the stored policy; the live check before approval confirms it on the manager.

## 4. Flow and screen

Two clicks after the list: **Check the list**, then **Approve and start** with the typed rule count.

1. **New**: job name, disable or delete, list by paste or file. Overwatch fills in vendor, manager and policy. Settings are on
   the same page, already filled.
2. **Check**: per line the rule, where it stands, its action, source, destination, service, last hit, and one result: will be
   changed, already disabled, needs a look, not found, found more than once. Risky classes stand unticked: blocking rule (not
   allow), rule of a shared layer or parent group, rule that opens an inline layer, traffic seen since the list was made,
   changed by another administrator. The estimate says how many commits and how long, from measured jobs.
3. **Approve**: approval binds one digest over the ordered rules, their content, the settings, the account and the commands. Any
   change makes a new approval necessary. Valid 24 hours.
4. **Watch**: progress (rule x of y, batch, time left), and the command window: what was sent and what came back, line by line,
   in the look of an SSH window, output only. During a commit a line appears at least every 15 seconds. Closing the page does
   not touch the job.
5. **Done**: report, log, rule copies, **Enable again**, **Delete these rules**.

"Delete these rules" opens a fresh check of exactly the rules this job proved disabled. Rules that were enabled again or changed
since are named and left out. One approval starts it. Before the 7 days the approval asks for a reason. The 7 days count from the
moment the gateways are seen to run the disabled rule (state `INSTALLED` of the read-only install status, installed after our
commit). If that cannot be proven, the screen says "not proven on the firewall" and the early-delete reason is needed.

A delete without an earlier disable job is allowed under decision 2 and 7; it always asks for the reason and shows that no
disabled rule is left to switch back on.

Mails: started, batch committed, waiting for you, stopped or unclear, finished. They carry counts and a link, no names.

## 5. Settings, all changeable before the run

| Setting | Default | Range |
|---|---|---|
| First batch | 10 | 0-50 (0 = none) |
| Rules per commit or publish | 500 | 1-500 |
| Text added to the description or comment | `Disabled by Overwatch job <job>` | up to 200 characters, or none |
| After each batch | go on | go on, or wait for a click |
| Account | the manager's reading account | any credential store entry for that manager |
| Longest wait for a commit | 30 minutes | 15-60 minutes |
| Stop after rules failed in a row | 5 | 1-50 |
| Start | now | now, or at a time (the approval still comes first) |

Check Point staff posts on the vendor's community recommend about 100 changes per publish and call a few hundred the upper end;
it was never measured here. The default stays 500 as decided; the first Check Point runs climb 2, 10, 100, 500 and the publish
time is recorded at each step. Above 100 the screen says so in one line.

## 6. How a batch runs

**Palo Alto** (Panorama XML API)
1. Sign in; check: our account has no pending change of its own, no foreign commit lock, no pending change in the device group.
   Otherwise stop before writing. This matters while a shared account is used: a partial commit publishes everything that
   account has pending.
2. Take the configuration lock. An existing lock of the same account counts as foreign.
3. Read the whole rulebase once, candidate and running. Each rule must have the same name, UUID and content as approved;
   otherwise it is skipped by name.
4. Store the copy of each rule: full XML, position and the nearest neighbours that stay.
5. Per rule: ledger row, then the request, then its answer. An unclear answer is settled by a read, never by sending again.
6. Read the rulebase once again: our rules are as wanted, **nothing else changed, same order**. Otherwise stop.
7. Partial commit for our account and this device group; wait for the job.
8. Read the running rulebase: every rule proven by UUID. Release the lock. Only now it counts as done.

**Check Point** (management API over HTTPS; `mgmt_cli -r true` is never used for writes)
1. Sign in per domain with a named session that carries the job id. Read the listed rules by UID; check locks and that the layer
   still belongs to the package.
2. Store the copy: full rule, section, neighbours, comment.
3. Per rule: read, compare, ledger row, change. The read before each write stays here; there is no lock like Panorama's.
4. Publish and poll its task. Unclear means the whole job stops, also for other domains.
5. A **new** session reads every rule back. Only then it counts as done.

**Delete** runs the same steps with the delete request, by the owner group or layer and the pinned identity, one rule per
request. It accepts only a rule that is disabled, unless the person asked for a direct delete with a reason. Inline-layer callers
and the vendor's default rules are always refused.

**Undo.** A disable is taken back by "Enable again": the old state and the old text return, only where the rule is still as we
left it. A deleted rule cannot be brought back as the same rule: it is created again from the copy at its old place and is
expected to get a new UID on Check Point; on Palo Alto this is `UNKNOWN`. The approval screen says so.

## 7. Speed

Measured on 2026-12-25/26: 3,594 rules, 19 runs with a commit, 29 commits; writing 5,733 s (1.3-1.8 s a rule), commits 4,469 s
(85-336 s, not related to the number of rules).

| Change | Gain for the same list | Condition |
|---|---|---|
| 500 per commit, first batch of 10: 9 commits instead of 29 | about 50 minutes | none, 500 was used that night |
| One read before and one proof after, instead of two reads per rule | 35-45 minutes, estimated | a test that the lock really stops a second account |
| No waiting question between batches | a few minutes and no attention | none; 6 of 10 such waits had been answered within 4-6 seconds |
| Start after 00:50 | commits took about 90 s instead of about 235 s | cause unknown, seen on one night |
| One kept connection | not measured | measured in the read-only part |
| Many rules in one request (`multi-config`) | possibly the largest | not in the first version: the vendor page could not be read; needs a test with one bad rule in the middle |

Together: about 1 hour 20 minutes instead of 2 hours 50 minutes, estimated. Check Point has no recorded run; what is certain is
that the full scan of all layers before the plan falls away, because the stored policy already knows the layer.

Never in parallel: two jobs on one manager, two writers in one device group or domain.

## 8. Where it runs

- Module `change`, listed in the Operations menu. Its own program `ui2-change` with its own database role; other deploys do not
  touch it. No other program can read a credential that is marked for writing.
- One short job per batch. After a restart Overwatch only reads, shows the state and waits for a click. It never sends a write
  twice.
- Two gaps of the job engine must be closed before the first write: a job whose writes are all answered but which dies before
  the next one matches no expiry query, and a cancelled job with an unclear write ends as `CANCELLED`
  (`JooqJobLeaseDao.findExpiredAllBoundaryNo`, `findExpiredUnconfirmedYes`, `findExpiredCancellationRequests`).
- Live window: one append-only event table, written with the ledger row and asked for by number every second. It holds typed
  steps and parsed answers, never raw replies, keys or session ids. The masked persona sees masked names and has no button.
- A stop switch in the database and a lock in the environment, both checked before each rule and each commit.
- The pasted text is only a search key. Commands are built from the name or UID the manager itself returned.

## 9. Delivery

| Part | Content | Writes to a manager |
|---|---|---|
| S0 | Finding the policy, new job, check screen, saved list, export for the present scripts | no contact |
| S1 | Live window on an existing read-only job | no new contact |
| S2 | Record ratified, contract frozen, `ui2-change`, account choice, pinned certificate, stop switches, job engine gaps, simulator of both managers | no |
| S3 | Live check on the manager | reads, approved one by one |
| S4 | Palo Alto: disable, enable again, delete, create again, on test rules, then 10, 100, 500 | yes |
| S5 | Check Point: the same ladder in one domain | yes |
| S6 | Cleanup runs of Policy Insights open such a job instead of a second engine | - |

Ladder for each vendor: three rules made for the test that match no traffic; disable, enable, disable, delete, create again; one
rule changed by hand between approval and run (must be skipped); a second account editing during the lock; a stop in the middle.
Then 10 real rules, then 100, then 500. The scripts' request sequence is the reference for the simulator tests.

## 10. Findings in the scripts, and dissent that stays open

Confirmed in the code:
- Check Point: after an unclear publish the other domains of the batch are still written; "disabled" is set without reading the
  rule back; the comment match is a plain substring, so `INC-123` is found in `INC-12345`.
- Palo Alto: after a failed commit the lock is released over unfinished changes; an existing lock of the same account is accepted;
  a foreign field change seen after the write only warns; pending changes only warn.
- Old Check Point delete script: one expired time object is enough, a rule with a second, valid one is deleted. Old Palo Alto
  delete script: commits the changes of every administrator. Neither may be reused.

| Dissent | By | Product Owner's decision |
|---|---|---|
| No delete in the first write release | Palo Alto, Operations, Devil's Advocate, Fable; Security and Check Point only with conditions | Delete is in, tried on small groups. Create-again is tested before a real rule is deleted. |
| Dedicated account before any write | Security, Palo Alto, Check Point, Fable | Reading account for now. The check for own pending changes and the credential separation of section 8 carry more weight until the script account is there. |
| Two persons for a delete | Devil's Advocate; Fable without an earlier disable | One is enough. |
| No more than 100 per publish on Check Point | Check Point seat, Fable | 500 by default; see section 5. |
| No blocking rules at all | Devil's Advocate, Check Point seat | Allowed when ticked. |

`UNKNOWN` until measured: what a Panorama device-group lock stops; whether a partial commit carries another administrator's move
or delete; UUID after creating a rule again; the Check Point comment limit; how another session of the same administrator is
discarded; whether the reading accounts may write at all.
