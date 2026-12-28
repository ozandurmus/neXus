# Rule change jobs: protected sites (2026-12-29)

## Status

`DRAFT` -- describes what the branch builds. It approves no device command and changes no contract.

## Why
Rules of a standby data centre have no hits while the site is passive and are still needed. Rules selected for disabling
because of zero hits therefore had to be enabled again.

## Settings
The protected sites (IPAM location names) are the existing setting `policy_schedule_settings.protected_sites` (V465),
chosen on the policy schedule settings screen and already read by the rule decisions. Rule change jobs read the same
choice, so sites are chosen in one place only.

Rule change jobs add one list of their own, one stored row (table `protected_site_settings`, migration number to be
reserved: `docs/design/drafts/protected_site_settings.sql.draft`):

- `extra_networks`: IPv4 networks protected in addition, at most 2000, stored as `a.b.c.d/len` with host bits cleared; an
  address alone is a /32; /0 is refused.
- revision, reason (1 to 500, required on every change), changed_by, changed_at. Audited.

Routes: `GET` and `PUT /api/v2/rule-change-settings/protected-sites`. The read uses `rule_change_settings_read`, the write
`rule_change_permission_write` (security administrator), as the other rule change settings. The read also shows the chosen
sites. The replay viewer holds neither.

## Protected networks
From the chosen sites, the same rows as for the rule decisions: the location name is equal (outer white space aside), the
IPAM row is active (not disabled, not missing) and smaller than /16.

One difference: a network whose environment is Test counts here and does not count for the rule decisions. The rule
decisions only stop proposing a rule. A rule change job disables or deletes it, which is the riskier act, and the
operator's own filter counted every network of the site, test networks included. The rule decisions are unchanged.

The extra networks count whatever their size: each was typed by a security administrator on purpose.

## Match rule
A rule touches a protected site when one of its source or destination address objects (host, network, range, a gateway
with a complete address list; groups by their members) lies wholly inside one protected network.

- `any` and a network wider than the protected one do not count. A range counts when both ends are inside one network.
- A negated cell does not count: it lists what the rule does not match.
- An object whose content is not known (unresolved, dynamic, FQDN, access role and the like) counts only when its name
  contains an IPv4 address inside a protected network.
- Only the rule's own cells are judged, not the rules of an inline layer it opens (that rule already warns
  OPENS_INLINE_LAYER).

A check that cannot read the chosen sites, the network list or the extra networks is refused
(503 `PROTECTED_SITES_NOT_READABLE`); it never passes as "nothing protected".

## Warning
Each such rule gets `PROTECTED_SITE_NETWORK` in the check, with the matched object, the protected network and its location
(or "extra network"). Like every warning class of a job it makes the rule `NEEDS_A_LOOK` and leaves it unticked, so an
approval without a further action never disables or deletes it. A person may tick the class to include such rules on
purpose (a rule with other warnings needs those ticked too); the warning stays. Nothing is refused. The approval panel says
in one line how many rules of protected sites are not selected or are selected on purpose. The replay viewer sees the code
without object, network or location.

The settings and the IPAM list are read at each check: a changed list, a changed choice of policy or a new job sees them;
a job already checked keeps what its check found. A delete job made from a finished disable job is judged again when it is
made: a protected rule starts unticked there too, even when it was ticked for the disable, and the warnings accepted in the
disable job stay ticked so that only this one has to be chosen. Jobs that enable or create rules again carry no such
warning.

## Leaving them out
The job page shows the warning at the top with the number of rules and one button, "Leave out the N rules of protected
sites". It is a change of the job (`PUT /api/v2/change/rule-jobs/{jobId}` with `leaveOutProtected: true`): the protected
rules that would be changed or could be ticked leave the job together with lines repeating them. The other rules keep their
check, ticks and compared content, so no rule is checked against anything new; the job gets a new digest. A job that would
be left without a rule is not emptied (409 `ONLY_PROTECTED_RULES`).
