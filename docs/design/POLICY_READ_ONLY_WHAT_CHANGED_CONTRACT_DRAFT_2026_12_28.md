# Read only the policies that changed, on Check Point and Panorama: contract draft

## Status

`DRAFT -- DO NOT FREEZE` (2026-12-28). Not implementation authority.

It approves no device command, gate row, frequency, migration, setting or product change. File and line numbers are those of
commit `f9b66f086`. Every statement about a vendor is marked with what supports it; what no record settles is `UNKNOWN`.

Origin: Product Owner, 2026-12-28: full policy reads take too long; updates on Check Point and Palo Alto must become
dynamic, as soon as possible.

Words used here: a **policy** is one Check Point policy package or one Panorama device group. The **marker** is the last
published session of a Check Point domain. To **carry over** a policy is to keep its stored copy without reading it again.

## 0. Summary

1. **Check Point.** One changed rule makes the product read every policy of the domain again, because it compares one marker
   for the whole domain. The product already has an approved command that lists what changed (`show-changes`), but it is off,
   it runs after the read instead of before it, and **no record shows it was ever run on a real server**. One trial on one
   small domain decides how far the read can be narrowed. Until then the whole domain is read, as today.
2. **Panorama.** The code to skip the firewall hit reads and to read one device group with its ancestors exists and is
   tested, but nothing can switch it on. The quickest safe gain does not need to know which group changed: read the
   configuration of all groups and leave the firewalls out.
3. **Limits that hold in every case.** A policy that was not read keeps its own old time. Hit counts keep their own time. The
   scheduled read stays and catches whatever this contract misses. Doubt always means: read the whole domain, or all groups.

## 1. What the code does today

`P/` is `ui2/worker-policy/src/main/java/com/securityexpert/nexus/ui2/worker/policy/`, `D/` is the sibling `.../worker/diagnostic/`,
`R` is `ui2/persistence-policy/src/main/java/com/securityexpert/nexus/ui2/persistence/policy/PolicyCollectionRepository.java`,
`S` is `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/policy/PolicyCollectionService.java`.

### 1.1 Schedule and modes

- The scheduled run starts after discovery at 00, 06, 12 and 18. Check Point is read `FULL` at 00 and `CHANGED_ONLY` in the
  other three; Panorama is read `FULL` every time (`R:28-33`).
- Check Point asks for hit counts only in `FULL` (`P/CheckPointPolicyCollector.java:161-164`). A `CHANGED_ONLY` read copies
  the last known counts with their original time; a new rule has none until the next `FULL` (`P/CpDomainReuse.java:215-273`).
- "Changed only" is on for every domain (`UI2_POLICY_CP_CHANGED_ONLY_DOMAINS: "*"`, `deploy/ui2/57-policy-deployment.yaml:159-160`).

### 1.2 Check Point: the domain marker and reuse

- The marker is `uid` plus `publish-time` from `show-last-published-session` (`P/CpDomainReuse.java:92-104`), read once per
  domain and run (`P/CheckPointPolicyCollector.java:246-255`).
- `decide` compares it with the marker of the newest domain run (`P/CpDomainReuse.java:105-174`, the comparison is line 143).
  Equal: every stored policy of the domain is taken over (`REUSED`). Different: `READ_SIGNAL_CHANGED`, and **every** package
  of the domain is read. There is no step between the two.
- Reuse also needs a complete previous run and, in a scheduled run, evidence at most 24 hours old
  (`P/CpDomainReuse.java:150-153`, `187-194`; `P/CpChangedOnlyDomains.java:39-44`). A domain with one policy that has an explicit
  UNKNOWN part is never reused (`P/CpDomainReuse.java:391-399`), so it is read whole every time.
- A layer used by several packages is read once **per package**: the layer list belongs to one package
  (`P/CpPolicyParallelCollection.java:366-371`, `382-391`).
- A restarted job already takes over single packages it had finished (`resumedPackage`, `P/CpDomainReuse.java:195-214`), and the
  run record already counts packages taken over and packages read (`record`, `427-433`). Per-package carry-over can build on both.

### 1.3 Check Point: `show-changes`

| Point | Fact | Where |
|---|---|---|
| Commands | C-1 `show-changes from-date to-date limit 10 offset N`, which answers a task id; C-2 `show-task ... details-level full`. Both have a signed-off gate row | `ui2/job-engine/.../jobs/policy/PolicyCompletenessGates.java:67-73`; migration V163 |
| Setting | `UI2_POLICY_CP_SHOW_CHANGES_TRIAL_DOMAIN`, one opaque domain reference; unset or malformed is off | `P/PolicyCompletenessSettings.java:28-29`, `83` |
| Live state | The setting is in no file under `deploy/`. No record in the repository shows a real answer: **never measured** | search of `deploy/` and `docs/` |
| When it runs | **After** the collection, so it cannot decide what to read | `P/PolicyCompletenessCoordinator.java:79-107`; called at `P/PolicyCollectionJobExecutor.java:220` |
| Bounds | 20 pages of 10 sessions; a task is asked every 5 s, at most 24 times; 15 minutes in all; its own session | `P/CpShowChangesReader.java:71`, `142-161`, `203-215` |
| What it stores | Per published session: session uid, time, administrator as a keyed hash, three counts, and at most 200 entries of `{uid, type, operation}` | `P/CpShowChangesReader.java:72`, `161-176`, `283-288` |
| What it drops | Names, and **any field that would say which layer or package a rule belongs to**. An object whose uid or type has an unexpected form is counted but left out of the list without a flag | `P/CpShowChangesReader.java:283-287` |
| Limit | Gate row: only when the marker changed, once per domain per 6 hours, at most 20 pages per run | migration V163, line 57 |

**Contradiction found, not resolved here.** That gate row makes no exception for manual requests. The code applies the
six-hour limit only to unscheduled automatic requests (`P/CpShowChangesReader.java:137`; `R:53`, `352-356`), so with the
setting on, two manual reads within six hours would both be allowed to ask. Question 1 settles it.

### 1.4 Check Point: reading one policy

- There is no class `CollectionScope`; the scope is the `policyId` of the request (`R:37-52`).
- `S:90-98` checks that the policy belongs to the source and domain and calls `enqueuePolicy` (`R:172-183`), manual only and
  Check Point only. The collector lists the packages and keeps the named one (`chosenPackages`,
  `P/CheckPointPolicyCollector.java:459-467`). The domain-wide object lists are not read (line 343).
- It writes nothing for the domain: no run row, no allowance stamp, no revision row (`R:37-39`, `359`; `P/CpDomainReuse.java:80-81`).
  The next domain read therefore still sees a changed marker and reads the whole domain.
- One job per management server at a time (`hasActiveJob`, `R:203-206`). Reading five policies this way is five jobs in a row.

### 1.5 Panorama

- `Options(skipHits, ancestorOnly)` (`P/PanoramaPolicyCollector.java:108-116`): `skipHits` leaves out every firewall read (line 282);
  `ancestorOnly` reads Shared and the target group's ancestor chain instead of all groups (`collectionOrder`, `454-467`).
- **Who can set them: nobody in production.** The only production call uses the form without options
  (`P/PolicyCollectionJobExecutor.java:214`), which means `DEFAULT`, both off. No request field, setting or screen carries them;
  only `PanoramaPolicyCollectorTest` passes others.
- So a read of one device group today still downloads every group, and asks the firewalls of that group for hit counts
  (`P/PanoramaPolicyCollector.java:215-238`, `282-287`).
- `skipHits` produces rules **without** hit counts, and nothing copies the earlier ones: the copying of 1.1 exists for Check
  Point only. The stored policy is replaced as a whole (`PolicySnapshotRepository.java:359-366`). Switched on as it is, it
  would remove the counts from the screen until the next scheduled read.
- A content hash per group exists (`lineageVersion`, `P/PanoramaPolicyCollector.java:642-678`): Shared plus the chain down to the
  group. It is recorded after the read as CHANGED or UNCHANGED and decides nothing about reading.

### 1.6 Panorama: `PanoramaConfigLogReader`

- On for the one Panorama named in the deployment (`deploy/ui2/57-policy-deployment.yaml:161-164`). It runs at the **end** of a
  policy job (`P/PanoramaPolicyCollector.java:330`, `479-497`), at most 4 pages of 1000 entries (`D/PanoramaConfigLogReader.java:77`,
  `182`), with a stored cursor. Automatic runs: at most once in six hours (line 150).
- It keeps: sequence number, device time, administrator as a keyed hash, command, result, a hash of the path, a rule
  reference, and the device group when the path names one (`364-392`).
- **The device group is looked for in the wrong form.** `containerRef` reads only the field `path` and only its XPath form
  (`90`, `389`, `394-400`). The analysis of 2026-12-17 found that `path` holds the command-line form and `full-path` the XPath
  form (`PAN_CHANGE_ACTOR_FROM_PANORAMA_CONFIG_LOG_2026_11_11.md` section 15). The rule reference was corrected then; the
  device group was not. Expected effect: the stored device group is empty. The number of empty rows is not recorded: `UNKNOWN`.

## 2. Check Point: finding the changed policies

### 2.1 Order of a read

1. Read the marker, as today. Equal to the previous one: reuse, as today.
2. Different: ask `show-changes` from the marker of the **last complete domain run** to the marker just read. This is the marker
   in the domain run row, not the separate cursor of `PolicyCompletenessCoordinator`.
3. Turn the answer into a set of policies (2.3), or into "whole domain" with a fixed reason.
4. List the packages, as every read does. A listed package with no complete stored copy is read. A listed package whose
   layers or installation targets differ from the stored copy is read.
5. Read the set, carry over the rest (section 3), and store the domain run with the new marker.

The new marker may be stored only when every policy was either read in this job or proven not to be affected. Otherwise the
next run would compare equal and hide the change.

A publish during the read is harmless: the marker was read first, so the next run sees a different one and asks again.

### 2.2 When the change list may be used at all

All of these must hold, else the whole domain is read:

- the answer finished, was read to its end and has no unattributed change (`TRUNCATED`, `unattributed > 0`: whole domain);
- the 200-entry limit was not reached and no entry was left out for its form (the reader must start to count those);
- the newest session of the answer is the session of the marker just read. Whether both commands use the same uid for one
  session is `UNKNOWN`. Without this check a time boundary error would go unnoticed: the vendor prints times by the minute
  in places (`P/CpDomainReuse.java:100`), and whether `from-date` and `to-date` include their own minute is `UNKNOWN`;
- the previous domain run was complete.

### 2.3 From a change to the policies that use it

"Local part" is what our own stored data can answer. "Vendor part" is what the answer must contain. The vendor part of
**every** row is `UNKNOWN` until one real answer was measured; the column names what exactly is missing.

| # | Change | Local part | Vendor part, `UNKNOWN` | Safe answer until measured |
|---|---|---|---|---|
| 1 | Rule modified or deleted | **Proven.** A stored rule keeps the vendor uid (`P/CheckPointPolicyMapper.java:213-232`). Every policy holding it is in the set, so a shared layer gives all its policies | Uid and type of the entry; whether a moved rule is reported as modified | Whole domain |
| 2 | Rule added | **Not possible locally**: no stored copy has the new uid | Whether the entry names its layer | Whole domain |
| 3 | Layer changed (ordered or inline) | **Proven** for policies stored with their layer uids (`P/CheckPointPolicyMapper.java:134-146`); an older copy has none | Type word for a layer; whether a rule change also reports its layer | Whole domain |
| 4 | Section title changed | Stored sections keep a hashed id only | Whether the entry names its layer | Whole domain |
| 5 | Package changed, added or deleted | **Proven**: the policy id is made from the package uid (`P/CheckPointPolicyCollector.java:295`), and every read lists the packages | Type word for a package; whether a changed layer list is reported on it | Whole domain |
| 6 | NAT rule modified or deleted | **Proven**: the NAT rule uid is stored per policy (`P/CheckPointPolicyMapper.java:163-170`) | As row 1 | Whole domain |
| 7 | NAT rule added | Not possible locally | Whether the entry names its package | Whole domain |
| 8 | Object changed | **Proven** for objects the stored policy resolved, group members at any depth included: the object id is made from policy and uid (`P/CheckPointPolicyMapper.java:284-334`). A policy holding a group whose members are not known counts as using it | Uid and type of the entry; whether a group change lists the group, the member or both | Whole domain |
| 9 | Object with its own NAT settings | Rules made by such settings are stored with `auto-generated` (`P/CheckPointPolicyMapper.java:169`) | Whether a change can add a NAT rule to a policy that does not use the object | Whole domain |
| 10 | Object used by no stored policy | **Proven**, by row 8, only if no policy has an unresolved group | As row 8 | Whole domain |
| 11 | Any other type | None | All of it | Whole domain, permanently |

Rows 1, 3, 5, 6, 8 and 10 can become narrow as soon as one real answer proves uid and type. Rows 2, 4 and 7 also need the
layer or package in the entry. **A new rule is an ordinary change, so row 2 decides how much this contract is worth.**

### 2.4 Shared layers, busy objects, the Global domain

- **Shared layer.** All policies using it are read. Today the layer is read again for each of them (1.2).
- **Object used by many policies.** All of them are read. If the set is the whole domain, the read costs what it costs today
  plus the change list. There is no shortcut that would still be true: the stored policy holds the object's values.
- **Object lists can be older than the change.** Group members missing in the rule answer come from the stored object list,
  which may be 24 hours old (`P/CheckPointPolicyCollector.java:474-484`, `P/CheckPointPolicyMapper.java:308-314`). When an object
  changed, the list of its type must be read again before the policies are built, or the new copy repeats the old members.
- **Global domain.** Whether a change there, or a new assignment, moves the marker of the domains that use it is `UNKNOWN`;
  so is whether their change list shows it. **Today's reuse has the same open question.** Safe answer: if the Global domain
  marker moved since the domain's last complete read, or was not read, read the domain whole.

## 3. The policies that were not read

1. A carried-over policy keeps its own collection time. The existing exception stays: when only a layer setting changed,
   the time moves by one microsecond so that the store accepts it (`P/CpDomainReuse.java:24-35`).
2. The copy carried over is the **newer** of the domain run's copy and the stored one: a policy may have been read alone since.
3. A carried-over policy older than 24 hours is read. Today that limit applies to scheduled runs only (1.2); here it applies to
   every partial read.
4. The run says what it did: "3 policies read now, 19 kept, oldest from 06:12". The packages read and taken over are already
   counted per domain (`P/PolicyCollectionTrace.java:182-191`); a new decision word, for example `READ_CHANGED_PACKAGES`, tells it
   from a whole read. The status word of the run row stays `COLLECTED`, so no migration is needed for it.
5. **A wrong time to fix first.** `S:64-69` shows the end of the job as the source's `collectedAt`. After a partial read that
   would present old policies as read now. The source must then show the oldest policy time, or "partly updated".
6. Hit counts stay on the scheduled read. They keep their own time (`HitCounts.collectedAt`), and a rule without counts
   says "not read yet", never zero.
7. The guard against sudden rule loss stays (`P/PolicyCollectionJobExecutor.java:256-263`), for read policies only.

## 4. Panorama

### 4.1 Which device groups changed

What the product reads is Panorama's running configuration (`action=show`). It changes on a **commit to Panorama**. A push to
the firewalls (`commit-all`) does not change it.

| Source | What records show | `UNKNOWN` |
|---|---|---|
| Commit entry in the config log | Measured 2026-11-13: `commit` with result `Submitted`, never `Succeeded`, in 100 entries (same record, section 13) | Whether a later entry confirms it; whether a partial commit names its groups |
| Push entry | `commit-all` with `Succeeded` was 74 of those 100 | Whether it names a device group |
| Change entry (`set`, `edit`, `move`, ...) | Always has a path; two path forms (1.6) | Whether every change names its group; the exact spacing of the command-line form |
| Syslog from Panorama | Accepted and recorded, starts nothing | The device-group field; the push word (`PO_DECISION_RECORD_2026_12_23_SYSLOG_FEED_FOUR_VENDORS.md`, section 2) |
| Our own content hash per group | Proven to cover Shared and the chain | Whether two answers for an unchanged group are byte-equal. The rows of `policy_revision` can answer this without a device call |

From a named group to the groups to read: the group and **all groups below it**, because a stored policy contains the rules
and objects of its ancestors. A change in Shared, a path that names no group, an unreadable or unfinished log, or more
entries than the page limit: all groups.

**A trap.** A change entry is written when somebody edits, which can be hours or days before the commit. A small read
between the two sees the old configuration, and the later commit may bring no new change entry for that group. So a commit
must lead to reading every group with a change entry since the last read of all groups, not since the last small read. An
edit older than that is still missed; the next read of all groups catches it.

### 4.2 Two sizes of read

- **Size A: all groups, no firewalls.** `skipHits` only. It needs no answer to any `UNKNOWN` of 4.1 and cannot miss a group.
  All policies are really read, so all get the new time. **Recommended first.**
- **Size B: the changed groups with their ancestors, no firewalls.** `skipHits` and `ancestorOnly`. Only after the log has
  proven on real changes that it names the group. The other groups keep their own time without further work.

### 4.3 The six-hour allowance

An automatic `CHANGED_ONLY` request for a Palo Alto source gets no job when the source was stamped in the last six hours
(`R:215-216`, `352-356`). The stamp is one per Panorama (empty domain reference), and **every** Panorama job sets it, manual and
scheduled ones too. A scheduled job runs every six hours, so an automatic read in between is practically always refused. A
manual request is not refused.

The rule is not only code. The gate rows say "automatic at most once per Panorama per 6 hours" (migration V117). The decision of
2026-11-26 (Q6) names caps for event-started reads, but it places Palo Alto in a later phase, and the gate rows were not
changed. Raising the frequency is question 6.

### 4.4 What must change

1. The request decides the options: `FULL` as today; an after-change read uses size A, later size B.
2. Earlier hit counts are copied with their own time, as on Check Point. Without this, size A must not be switched on.
3. An after-change read gets its own allowance key and limit, apart from the scheduled one.
4. For size B: the log is read **before** the configuration; the device group is taken from `full-path` first, as the rule
   reference already is; `collectionOrder` accepts several groups instead of one.
5. For an automatic start: the database allows event-started jobs for Check Point policy reads only (migration V291).

## 5. What a syslog event adds

**It adds the moment.** Without it a change waits for the next scheduled read or for a person pressing the button.

**It cannot say what changed.**

- Check Point: accepted are operations 7, 39, 40 and 41, all installs or global assignments. A **publish** has no known
  operation number, and the marker moves on publish. An install event can therefore come long after the change was read, and a
  change that is published but not installed sends nothing.
- The parsed event has no field for package, layer, rule or device group (`ParsedPolicyChangeEvent.java:16-24`). The object name
  is ignored on purpose.
- An enrolled sender is not linked to a domain (migration V323, header). Without that link an event only says "something on
  this server".
- Plain syslog proves neither delivery nor sender. An event without a clear result is `UNKNOWN` and starts nothing.

**Today it starts nothing.** By the records the switch is off, and no production code asks the class that decides about starting
a job (`EventTriggerSubmitDecisionService`).

**A missed event** is caught by the scheduled read: at most about six hours later, plus the run time. That read compares
markers and never relies on events. It must stay.

## 6. Expected minutes (estimates, not measurements)

Input: the three cases of 2026-12-28 with 4 sessions, and 19.6 s for a page of 100 rules with hit counts.

- Pages alone: 20,000 rules are 200 pages, 200 x 19.6 s / 4 = 16.3 min; measured 24. 38,000 rules are 380 pages, 31.0 min;
  measured 44. The real read takes 1.4 to 1.5 times the pages alone (NAT, objects, lists, start-up).
- So the estimate uses the measured pace, which includes all that: 833 and 864 rules per minute.
- Added per read: 1 to 3 minutes for marker, layer list, package list and change list. **This is an assumption**; the change
  list alone waits at least 5 s per page, and its real time is unmeasured.

| Case | Today | One average policy changed | A change that touches every policy |
|---|---|---|---|
| Domain, 22 policies, about 20,000 rules | 24 min | 909 rules: 1.1 + 1 to 3 = **about 2 to 4 min** | about 25 to 27 min |
| Domain, 7 policies, about 38,000 rules | 44 min | 5,429 rules: 6.3 + 1 to 3 = **about 7 to 9 min** | about 45 to 47 min |
| All of Panorama | 10 min | size B: **about 0.5 to 2.5 min** | size A: **about 2 to 5 min** |

- For another policy size: 1 to 3 minutes plus rules / 850. The size of the largest policy in each domain is not in the
  numbers above; if one policy holds most rules, its change costs nearly the full time.
- The pace is that of pages **with** hit counts. An after-change read does not ask for them. No page time without counts was
  measured, so no gain is claimed for it.
- Panorama: the plan of 2026-10-18 counted 4 general reads, 54 groups and 128 firewall hit reads. Spread evenly over 10
  minutes that is 3.2 s per read, so 58 reads take 3.1 min; counting the key request each firewall also needs, about 2.
  Size B assumes two ancestors. The upper end of both sizes adds the application catalogue, which may take up to 120 s. An
  even spread is an assumption, and the counts may have changed since October.

## 7. The trial, the lanes, the questions

### 7.1 One trial on one small domain

**Domain.** The smallest one, already the default of the reuse trial: 917 rules in 2 policies when it was chosen on 2026-10-18
(`P/CpChangedOnlyDomains.java:14-18`). A whole read takes about 1 minute by the pace above. It must have two policies and somebody
who changes it.

**Mode: shadow.** The whole domain is still read, exactly as today. The product only calculates which policies it *would*
have read, and compares. Nothing on screen can become wrong during the trial.

**Before it.** Lane 1 (below) must be live. With today's reader the trial would give counts only and could not say whether a
rule names its layer. The gate rows list the telemetry the reader may write, and the extra counts are not in that list, so
question 2 covers them too. Then the setting of 1.3 names the domain.

**Steps**

1. Read the domain once completely; note marker and time.
2. A firewall administrator publishes ordinary changes, each in a publish of its own: (a) change one rule, (b) add one rule,
   (c) move one rule, (d) change one NAT rule, (e) add one NAT rule, (f) change one address object used by one policy,
   (g) change the members of a group. If the domain has them: (h) one rule in a shared layer, (i) one Global domain change.
   Overwatch changes nothing.
3. After each publish, read the domain. A second read within six hours is only possible after question 1 is answered;
   otherwise one publish per scheduled window.
4. During one read, the administrator looks at the open sessions and locks of the domain on the management server.

**Recorded, as counts, yes/no and `MATCH`/`MISMATCH` only; no names, uids or raw answers**

| Measurement | Decides |
|---|---|
| Result, sessions, changes added / modified / deleted, unattributed, left out for their form | whether the list can be used (2.2) |
| Per type word: how many entries have a uid | rows 1, 3, 5, 6, 8 |
| Per type word: how many have a layer or package field, by field **name** | rows 2, 4, 7 |
| Newest session of the answer against the marker | the completeness check of 2.2 |
| Calculated policies against policies whose stored rules or objects really differ: `MATCH`, `MISSED`, `EXTRA` | everything |
| Seconds for the change list, polls, seconds for the whole read | section 6 |
| New session or lock seen by the administrator: yes / no | whether the command is harmless |

**Pass:** `MISSED` is 0 for every change kind, (a) to (g) were each seen at least once, and no lock appeared. A kind that was not
seen stays "whole domain". `EXTRA` costs time, not truth. **Stop:** one `MISSED`, one lock, or a server slowdown: setting off.

### 7.2 Lanes, in order

Each is a separate change with its own tests. Files are under the paths of section 1.

| # | Lane | Files | Needs |
|---|---|---|---|
| 1 | Change list: count entries left out, count layer and package fields by name; shadow comparison | `P/CpShowChangesReader.java`, `P/PolicyCompletenessCoordinator.java`, new `P/CpChangedPackages.java` (pure: stored policies and change list in, set or "whole domain" with reason out), their tests | question 2 |
| 2 | Panorama size A for the manual "changed only" request, with hit counts copied | `P/PanoramaPolicyCollector.java`, `P/PolicyCollectionJobExecutor.java`, `P/PolicyHitCounts.java`, `PanoramaPolicyCollectorTest` | question 7 |
| 3 | Honest times: oldest policy time, "read now / kept" | `S`, the policy source row in `ui2/frontend/src`, tests | question 8 |
| 4 | Trial setting, then the trial | `deploy/ui2/57-policy-deployment.yaml` (guarded path) | lane 1, question 3 |
| 5 | Check Point partial domain read, off unless a setting names the domain | `P/CpDomainReuse.java`, `P/CheckPointPolicyCollector.java`, `P/CpPolicyParallelCollection.java`, `P/PolicyCollectionTrace.java`, tests for both the serial and the parallel path | trial passed, lane 3, questions 1 and 9 |
| 6 | Panorama log: device group from `full-path`; count of named and unnamed changes | `D/PanoramaConfigLogReader.java`, `D/PanRuleRef.java`, tests | none |
| 7 | Panorama size B: log first, several groups | `P/PanoramaPolicyCollector.java`, `D/PanoramaConfigLogReader.java`, tests | lane 6 measured |
| 8 | Separate allowance for after-change reads; gate frequency | `R`, one migration (number reserved then), PostgreSQL integration tests | questions 1 and 6 |
| 9 | Start by event: sender linked to a domain, submit path | `ui2/service/.../eventtrigger/`, one migration, safeguards of the 2026-11-26 record | lanes 5 and 8, questions 4, 5 and 10 |

Lanes 1, 2 and 6 can run in parallel; lanes 1 and 2 each wait for one answer. Lane 2 gives the first visible gain.

Tests every reading lane must have: a carried-over policy keeps its time; a doubtful list reads everything; a missed policy cannot
be stored under the new marker; a restarted job keeps its decision; no hit count gets a newer time than its own read.

### 7.3 Questions for the Product Owner

1. May Overwatch ask the Check Point server for its change list at every after-change read, instead of once per domain in six
   hours? **Recommendation: yes, after the trial, at most 6 times per domain per hour, the cap
   chosen on 2026-11-26 for event-started reads.**
2. May the change list be switched on for the one smallest domain, as a trial that changes nothing on screen and also counts
   which field names the answer has? **Recommendation: yes.**
3. Which firewall administrator publishes the seven ordinary changes in that domain and looks for locks?
   **Recommendation: one named person, outside business hours.**
4. Should after-change reads start with a button first and by event later? **Recommendation: yes; the button needs no new
   permission for automatic reads.**
5. Is it enough that an event starts a read on install, not on publish? **Recommendation: yes; the scheduled read brings
   published but not installed changes.**
   **Correction, 2026-12-28:** this recommendation is withdrawn. The Product Owner decided that a **publish** shall lead to
   the read of the changed policy (`PO_DECISION_RECORD_2026_12_28_POLICY_READ_AT_PUBLISH.md`), and the publish and change
   messages of the pilot server were measured there. This document stays `DRAFT`.
6. May Panorama be read automatically between the six-hour reads, without the firewalls? **Recommendation: yes, at most once in 10
   minutes and 6 times an hour.**
7. May the existing "changed only" read of Panorama stop asking the firewalls for hit counts, which then keep their older time?
   **Recommendation: yes; the full read and the scheduled read still ask.**
8. May the screen show "3 policies read now, 19 kept, oldest from 06:12" in place of one time for the whole source?
   **Recommendation: yes.**
9. Is a kept policy acceptable up to 24 hours after it was read, the limit scheduled reads already use? **Recommendation: yes.**
10. May an administrator link each syslog sender to one Check Point domain when enrolling it? **Recommendation: yes; without it an
    event cannot start a small read.**
11. The frozen record of 2026-11-26 (Q7) puts reads of single policies in a later phase; is that phase now open?
    **Recommendation: yes, recorded as an amendment when this contract is frozen.**
12. If the change list does not say which layer a new rule is in, should a new device command be proposed for it?
    **Recommendation: no; read the whole domain and count for two weeks how often it happens.** No such command is assumed here.

## 8. Not in this contract

- Any change of the scheduled reads, their hours, or the hit-count reads.
- FortiGate and Cisco ASA.
- Reading a shared layer once per domain instead of once per policy. It could shorten **every** Check Point read, the nightly one
  too, and needs no new command. How much is `UNKNOWN`: the share of rules in shared layers was not counted. It can be
  counted from stored data and is worth its own lane.

## 9. Cross-references

- `POLICY_COLLECTION_COMPLETENESS_PLAN.md` sections 6, 8 and 9: the approved commands and the list of `UNKNOWN`s.
- `PO_DECISION_RECORD_2026_10_18_POLICY_COMPLETENESS.md`: approval, one target at a time.
- `PO_DECISION_RECORD_2026_10_02_CP_POLICY_PARALLEL_SESSIONS.md`: sessions, and the page time of 2026-12-28.
- `PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md`: caps, safeguards, phases.
- `PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md`, `PO_DECISION_RECORD_2026_12_23_SYSLOG_FEED_FOUR_VENDORS.md`: the feed.
- `POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md`: earlier design, itself a draft.
