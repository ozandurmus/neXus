# Rule change jobs: speed, what the operator's scripts do faster and what Overwatch may take over

## Status

`DRAFT` for part 4 (proposals; nothing of it is built, the Product Owner decides each one). Part 3 describes what is built on
branch `peer/fg609/rule-change-speed`: it sends no new or changed request, changes no stop, state or proof of
`RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md` (FROZEN) or `RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md` (FROZEN), and needs no
decision. This note edits no FROZEN document.

## 1. Source

The operator keeps local scripts that disable expired rules from a list, one for Panorama (two copies; the newer one is the
faster) and one for Check Point, with tests of its bulk read and its batches. They were read, never run; no name, address or
credential of them is copied here. Overwatch code read: `ui2/worker-change/.../rulechange/cp/CpRunDriver.java`,
`CpRuleChangeClient.java`, `pan/PanRunDriver.java`, `pan/PanRuleChangeClient.java`, `run/RunFrame.java`.

## 2. Techniques found in the scripts, and where Overwatch stands

| # | Technique (script) | Overwatch today | Class |
|---|---|---|---|
| T1 | Panorama: one read of a whole rulebase (`type=config`, `action=get`, rules xpath) before the writes, instead of one read per rule | Already so (contract 6.1 step 3, P3 whole rulebase, candidate and running) | done before |
| T2 | Panorama: the writes are proven by one read of each rulebase after them, per rule from that read | Already so (6.1 step 5); running proof after the commit also by whole rulebase (step 7) | done before |
| T3 | Panorama: one key for the whole run | Already so (one P1 per run, reused by every batch) | done before |
| T4 | Panorama: partial commit scoped to our admin, up to 500 rules per commit, no wait between batches | Already so (P9 partial with our account; rules per commit 1-500 set by the person; pause after a batch only when the person sets it) | done before |
| T5 | Panorama (newer copy): HTTP keep-alive, one TLS connection for many requests | Every request opens a new connection, so that the pinned certificate is checked for each request | B (proposal S3) |
| T6 | Panorama: the configuration locks read once for "ours is listed" and "no foreign lock" | Step 2 read them twice in a row | **A, built** |
| T7 | Check Point: one session per domain and batch, one publish per batch (100 rules by default) | Already so (contract 6.2, one session, one publish; rules per publish set by the person, 1-500) | done before |
| T8 | Check Point: `show-package` read once per package and domain, kept for every layer of it (script `LinkChecker`) | Read once per layer, also for several layers of the same package | **A, built** |
| T9 | Check Point: one bulk read of a layer (`show-access-rulebase`, pages of 500, `details-level: standard`, object dictionary) for layers with 10 or more listed rules, used instead of a read per rule before the write | Overwatch reads the rulebase pages (standard) only for places and neighbours; every rule is read with `show-access-rule` `details-level: full` for its copy (step 2), again just before its write (step 3), and again in a new session after the publish (step 5) | B (proposals S1, S2) |
| T10 | Check Point: the answer of `set-access-rule` is the proof of the write; the rule is read again only when that answer is lost | Overwatch also takes the answer as the write's proof and reads only on a lost answer; but the frozen step 5 reads every rule again in a new read-only session after the publish | B (proposal S1) |
| T11 | Check Point: page size halved on a failing large page (500 down to 50) | Fixed 500 (contract C2 names `limit: 500`) | B (part of S1) |
| T12 | Check Point: publish task polled every 3 s | Every 2 s (contract 6.2 step 4): Overwatch is already faster here | done before |
| T13 | Parallel requests | Neither the scripts nor Overwatch do it; `AGENTS.md` forbids more concurrency without the vendor interaction-safety gate | not proposed |

## 3. What is built (class A: the same requests, fewer of them)

**A1, Check Point, T8.** In step 2 the run reads each policy package once per batch and keeps the answer for every layer of
that package in the batch (`CpRunDriver.Run.layer`, map `packages`). Same request (`show-package {name}`), same session,
moments apart; the check "the layer still belongs to the package" is made for every layer exactly as before. A package the
manager does not know still stops the run with `PACKAGE_NOT_ON_MANAGER`.

**A2, Palo Alto, T6.** In step 2, after our lock is added, one `<show><config-locks/></show>` answers both "ours is listed"
(else `OUR_LOCK_NOT_LISTED`, `UNCLEAR`) and "no foreign configuration lock covers the group" (else `FOREIGN_LOCK`, our lock
removed); the commit locks are read right after, as before (`PanRunDriver.Run.lock`).

Unchanged: every lock and pending-change check, the copy before the first change, the read by UID just before each write, the
ledger row before every changing request, no request sent twice, the publish/commit followed to its end, the per-rule proof
(new read-only session on Check Point, whole running rulebase on Panorama), discard and take back, every stop code.

Tests (simulators, `:worker-change:test`): `CpRunDriverTest.aDisableOfFiftyRulesInFiveLayersOfOnePackageReadsThePackageOnce`
and `PanRunDriverTest.aDisableOfFiftyRulesReadsTheConfigurationLocksOnceAfterTheLock` count every request of a 50-rule job;
`PanRunDriverTest.firstWriteNumber` moved from 14 to 13 requests. All other tests keep their results.

### Requests per 50-rule disable job (one batch), without the task or job polls

| Vendor, shape | Before | After | Per rule |
|---|---|---|---|
| Check Point, 50 rules in 1 layer | 207 | 207 | 3 reads + 1 write |
| Check Point, 50 rules in 5 layers of 1 package | 215 | 211 | 3 reads + 1 write |
| Palo Alto, 50 rules | 70 | 69 | 1 write |

Check Point: 2 sign-ins, 2 sign-outs, package reads, rulebase pages, 150 rule reads, 50 writes, 1 publish (+ task polls every
2 s). Palo Alto: 1 key, 2 change checks, 3 configuration-lock and 2 commit-lock reads, lock add and remove, 4 candidate and 4
running rulebase reads, 50 writes, 1 commit (+ job polls every 5 s).

**What this means.** Palo Alto was already at the scripts' request count. Check Point is not: the script sends about one
request per rule, Overwatch four. That gap is the frozen contract's own proof (copy, read before write, read after publish),
so it is not closed by class A. It needs the decisions of part 4.

### Not built, because it would weaken a proof

- Read only the Panorama rulebase section (pre or post) the batch touches: the pending-change check compares candidate and
  running of both, and the rest-unchanged proof covers both.
- Check Point: skip the per-rule read of a rule the rulebase page shows disabled: a locked and disabled rule would be reported
  `ALREADY_DISABLED` instead of `LOCKED_BY_ANOTHER_SESSION`, and `enabled` of a standard page is not proven against the full
  read.

## 4. Proposals for the Product Owner (class B; none built)

**S1, Check Point: the bulk read with full details.** Send `show-access-rulebase` with `details-level: "full"` (today
`"standard"`) and use its rules, instead of a `show-access-rule` per rule, for the copy (6.2 step 2) and for the proof in the new
read-only session (6.2 step 5). Change: the argument `details-level` of C2 `show-access-rulebase`, a smaller page when a full page
fails (500, then 250, 100, 50), and the text of 6.2 steps 2 and 5. Rehearsal needed first: a full page must carry for each rule
the same fields as `show-access-rule` full (lock state, resolved objects, comments), or the content digest is not the same and
the proof would be weaker. Gain: 2 requests per rule. 50 rules in 5 layers: 211 to 116 (100 rule reads fewer, 5 page reads more
in the proof session).

**S2, Check Point: no second read just before the write.** Keep the step-2 read in the same session and take the
`set-access-rule` answer (it carries the rule) as the check: its content digest must equal the copy's and its comment the wanted
text; any difference discards our session, as a warned write does today. Change: the text of 6.2 step 3 only, no new request.
What is given up: a change published by another administrator between step 2 and the write, to the comment only, would be
overwritten (the script accepts and documents the same). Gain: 1 request per rule; with S1, 50 rules in 5 layers: 116 to 66.

**S3, both vendors: one TLS connection per run.** Keep the connection open (HTTP keep-alive) after the handshake that checked
the pinned certificate, instead of a new connection per request. Same requests. What changes: the certificate is checked at each
new connection, not at each request; a pin withdrawn by a `security_admin` during a run takes effect at the next connection.
This is a security setting (contract section 8, the client's design note), so it is the Product Owner's decision. Gain: one TCP
and TLS handshake per request; on a Check Point job of about 200 requests, roughly 20-60 seconds at 100-300 ms per handshake.

Built for Check Point on branch `peer/fg609/cp-one-connection` (not for Palo Alto): the requests of one client share one connection, and before each request on a kept connection the stored acceptance of the certificate its handshake showed is asked again, so nothing is sent without it. A release waits for the Product Owner's decision.

**S4, Palo Alto: one lock for consecutive batches of the same device group.** Keep our lock between two batches of the same group
instead of removing and adding it, with the checks of step 1 read once. Change: the text of 6.1 (the lock is per batch today).
Gain: about 10 requests per further batch; small next to the commits, so recommended last.

Recommendation: S1 after a rehearsal on one domain (largest gain, keeps every proof per rule), then S3, then S2. S4 only if
batches are small.
