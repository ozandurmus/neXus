# PO decision record -- 2026-12-26: policy insights give one decision per rule

## Status

**RATIFIED -- PO APPROVED 2026-12-26** (chat). It adds a list beside Policy > Insights; the six risky-rules lists, the
insight types, their counts and the insight definition version stay as they are. It adds no device command and no write.

## Question and answers

The Broad list needs 4 points, so it showed 8 rules of a policy where 201 are wide. An operator needs one answer per rule:
what to do, why, and how much the rule opens.

Product Owner (translated): "Let us find a different method, not broad or risky, that builds a similar way of thinking and
gives this kind of improvement proposal."

After seeing it tried on two policies: "Yes, start."

## The method

Each enabled accept rule of a security rulebase gets exactly ONE decision: the first line that applies. Vendors: Check Point
and Palo Alto (the others carry no hit data: `supported:false`).

0. A source, destination or service cell that cannot be resolved, or is negated: `CANNOT_TELL` / `CELL_UNREADABLE`. Never
   counted as fine. An access role in the source cell is the one exception (amendment 2026-12-27).
1. Source and destination both hold only firewall or management objects: `KEEP` / `FIREWALL_OWN_RULE`.
2. The rule was created or changed in the last 60 days (`last-modified`, read as `RuleTighteningAnalysis` and
   `RuleReferenceDates` read it): `WAIT` / `CHANGED_RECENTLY`. No date stored: this line does not apply.
3. PROTECTED = a referenced object (group members resolved) lies wholly inside an active IPAM network of a protected site,
   that network being smaller than /16. An Any or /8 cell that merely contains such a network does NOT make the rule
   protected.
   Protected and (not wide, or not used): `KEEP_PROTECTED` / `PROTECTED_SITE`, caution `NOT_USED` when it is not used.
   Protected, wide and used: go on; the answer of line 6 carries the caution `PROTECTED_SIDE_STAYS` (only the wide side is
   narrowed).
4. Not used = the counter is known and is 0, or the last hit is older than the unused-days setting (`unusedDays`, as in the
   Unused queue). An unknown counter is never "not used": continue, and add reason `HITS_UNKNOWN` when the rule ends in
   `KEEP`.
   Not used: `DISABLE` / `NO_HIT_RECORDED` or `LAST_HIT_OLD`, always with caution `CONFIRM_IN_LOGS`;
   `USED_NEAR_THRESHOLD` when the last hit is at most 30 days older than the limit (a quarterly job looks like this).
   BUT when an earlier enabled accept rule fully covers it and that earlier rule is itself decided `NARROW`,
   `CHANGE_SERVICE`, `TURN_ON_LOG` or `DISABLE`: `WAIT` / `COVERING_RULE_WILL_CHANGE` with that rule in `relatedRules`: its
   counter is zero because the earlier rule takes the traffic, and the traffic may reach it once the earlier rule is
   narrowed.
5. Used, but an earlier enabled accept rule fully covers it (the stored PROVEN I1 finding, same action): `DISABLE` /
   `COVERED_BY_EARLIER_RULE`, unless that earlier rule is itself going to change: then `WAIT` as in line 4.
6. WIDE = Any; or, in source or destination, one contiguous IPv4 range of at least 65,536 addresses after merging; or, in
   service, one contiguous range of at least 100 ports. (`application-default` is not wide.)
   Wide and used: not logged: `TURN_ON_LOG` / `NOT_LOGGED`. Otherwise, when only the service is wide and every wide range is
   a dynamic range (starts at 1024 or above, holds at least 10,000 ports, ends at 65,000 or above): `CHANGE_SERVICE` /
   `DYNAMIC_PORT_RANGE`. Otherwise `NARROW` with one reason per wide field.
   Caution `HIDES_LOWER_RULES` with those rules in `relatedRules` (at most 20) when rules below it are in `WAIT` because of
   it.
7. Otherwise `KEEP` / `NOTHING_TO_DO`.

OPEN SPACE = source addresses x destination addresses x (protocol, port) pairs, each cell merged first so nothing counts
twice; Any address = 2^32, Any service = 131,072 (tcp and udp). Unknown (null) with an application-default service or a
service without ports. It orders the rows (largest first, unknown last, then rule number); it is a size, never a risk score.

A decision is a proposal for a person. It changes nothing, reads no device, and is no proof that a rule is unused.

## How the server reads the method

These points are the implementation's reading where the method does not say; each takes the more careful side.

- A firewall or management object is a gateway or management class of object; its addresses are the ones it lists. One that
  lists no address makes the open space unknown.
- A Check Point application in the service cell has no stored ports, like `application-default`: not wide, open space
  unknown.
- An address object that only has IPv6, or is dynamic (access role, zone, name, feed), cannot be resolved (line 0). An
  access role in the source cell is read as amendment 2026-12-27 says.
- "Not logged" means a stored setting that says so (Check Point track `None`; Palo Alto log start and end both `no`). An
  unknown setting is not "not logged".
- The unused window is never below 90 days, as in the Unused queue.
- A protected group is judged member by member: one member inside a protected network makes the rule protected.
- "That earlier rule is itself decided" reads the earlier rule's answer of the first pass, so a chain of covered rules waits.
- A `COVERED_BY_EARLIER_RULE` answer also names the covering rule in `relatedRules`.

## Amendment 2026-12-27, the screen

Product Owner, after seeing the live Rule decisions screen, an analysis with Fable and both screens side by side
(translated): "OK, let us go ahead with Fable's." The design is `docs/design/RULE_DECISIONS_SCREEN_FABLE_2026_12_27.md`.
The method and its answers do not change.

What moved: the policy page's Insights tab is now two tabs, Plan and Findings. Plan shows these decisions as the work, in
the order of work (turn on logging, disable, narrow, change the service, install and check, come back later), with Needs a
person, Protected site and Keep folded below, one line per rule that opens in place, and ticked rules that can be copied or
saved as CSV. Findings holds every card and queue of the former Insights tab except the Rule decisions card, unchanged. The
old address `tab=insights&queue=decisions` opens Plan; every other `tab=insights` address opens Findings.

## Amendment 2026-12-27, the tab names

Product Owner (translated): "The screen name stays Policy Insights. The basic work is clear and that was the old insights.
The new, wider screen is for what could be done better. Put it in as an extra feature under a different name."

This replaces the names, order and addresses of the amendment above. The tab Findings is `Policy Insights` again, stands
first in its group and is what links to insights, hygiene or a finding open. The tab Plan is `Rule improvements`, stands
after it and is an extra. `tab=insights` (written by the screen), `tab=findings` and `tab=hygiene` open Policy Insights;
`tab=improvements`, `tab=plan` and `tab=insights&queue=decisions` open Rule improvements. The content of both tabs is
unchanged; the former Rule decisions card does not come back.

## Amendment 2026-12-27: a user group as the source

Question: may rules whose source holds an access role, nearly all of the undecided ones, be decided from their use,
destination and service, marked "source is a user group"?

Product Owner (translated): "Yes, decide them."

- An access role in the SOURCE cell no longer makes the cell unreadable. It holds an unknown number of addresses: the open
  space of the rule is unknown, the source is never called wide because of the role, and the role is never protected and
  never a firewall object. Other members of the same cell are judged as before. The other lines of the method, their order
  and their thresholds do not change.
- Each decision of such a rule, `KEEP` included, carries the caution `SOURCE_IS_USER_GROUP`: "Source is a user group: its
  addresses are not known here, so the decision rests on use, destination and service."
- Still `CANNOT_TELL`: a negated cell; an access role in the destination; any other object that cannot be resolved (zone,
  domain name, feed, unsupported type), also when it stands beside an access role in the source.
- The covering-rule finding is read as before; what counts as proven cover is not widened.

## Amendment 2026-12-27: "unused" is the rule of Policy Insights

The first lists called a rule without a hit `DISABLE` 60 days after its last change, while Policy Insights (I10) holds the
same rule back. Product Owner (translated): "Put this setting back to the old order."

- A rule is `DISABLE` for non-use (`NO_HIT_RECORDED`, `LAST_HIT_OLD`) only when Policy Insights offers the same rule for the
  same policy, the same stored collection and the same number of unused days, and does not mark it "not a removal candidate
  yet" (added or changed in the last 90 days, or the change history cannot be read). The server asks one shared test.
- A rule with an unused counter that fails this test is `WAIT` / `UNUSED_NOT_PROVEN_YET`: "No hit, but the rule changed
  inside the unused window: look again when it is older." It is never `DISABLE`, `NARROW` or `KEEP`.
- Policy Insights' proof of age is followed as it is. A rule changed more than 90 days ago but inside the unused window is
  offered there once Overwatch has watched it for the whole window (basis `OVERWATCH_OBSERVED`); it is then `DISABLE` here
  too.
- The order of the method does not change. Line 2 (changed in the last 60 days) still answers first; a protected site is
  still `KEEP_PROTECTED`; a rule covered by an earlier rule that is going to change is still `WAIT` /
  `COVERING_RULE_WILL_CHANGE`.
