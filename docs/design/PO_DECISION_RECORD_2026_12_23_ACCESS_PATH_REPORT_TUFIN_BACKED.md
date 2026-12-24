# PO decision record -- 2026-12-23: access path report, answered by Tufin for now

## Status

RATIFIED -- PO APPROVED 2026-12-23. PO words given in chat and recorded by the engineering session.

## Context

The PO was sent an access path report and asked for it to become a saved report:

- "Son gönderdiğin rapor tipini kayıtlı rapor olarak ekleyelim" (let us add the report type you just sent as a saved report).
- "Şu an için Tufin destekli yapılsın, sonrasında biz devreye gireriz" (let it be Tufin-backed for now; we take over later).

## Decisions

1. **A saved, named access query**: 1 to 50 source IPv4 addresses, 1 to 20 destination IPv4 addresses, at most 200 pairs, one
   service. It can be run again. Every run answers each source-destination pair separately: blocked or not, by which firewall
   and rule, and which rules the other firewalls have.
2. **Tufin SecureTrack answers for now.** The evaluation of the answer is Overwatch's own and sits behind an interface that the
   Overwatch path engine can implement later. Moving to that engine needs no new decision, only the enrolled devices.
3. **The one approved request**, and no other:
   `GET /securetrack/api/topology/path?src=<ip>&dst=<ip>&service=any&includeIncompletePaths=true` with
   `Accept: application/json`. One request at a time, timeout 120 seconds, one retry, answer cap 20 MB. A larger or cut answer
   is a failed pair, never a partial result. The raw answer is held in memory only and discarded after parsing.
4. **The service is `any` only.** The value SecureTrack takes for a protocol and port was not established in Tufin's official
   documentation, so nothing else is offered or sent.
5. **The connection is off by default.** One settings row (`security_admin`): host, port, enabled, a credential reference in
   the existing credential store, and the certificate pinned on first use; a changed certificate is refused until accepted.
6. **Roles.** Read: the roles that hold both the path analysis read and the policy read. Create and run: `security_admin` and
   `operation_admin`. Connection settings: `security_admin`. AIView reads only, with addresses, device, policy and rule names
   masked; it never sees the settings and never creates or runs.

## What this narrows, and what it does not

This narrows `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` **for this report only**: here a Tufin answer is
shown to a user as the basis of a result (Q1 there keeps Tufin a second opinion for path analysis).

Unchanged:

- Trace. Tufin is never an input to Trace, never closes an `UNKNOWN` there and never sets a next hop (Q5 there).
- Every result of this report names its source (`TUFIN`) and its read time. A result is what Tufin said then; it is no device
  observation and no authorization input.
- No network device is contacted, and no device command or gate row is added.

## Evaluation rules

- Each entry route is judged by itself; a dead end is no route. A firewall on every way to the destination is mandatory; the
  members of a redundant pair are alternatives.
- Only devices Tufin types `mgmt` are firewalls. ACI, routers and load balancers are hops; their rules are not firewall rules.
- Several rule lists on one firewall must all permit; the strictest verdict wins. Rules below a full any-any rule are not
  reached and are left out.
- `any`, `All` and `Any (ipv4)` mean everything. A named group such as `TCP_All_...` is shown as given and is not read as all
  TCP, because no definition proves it.
- User rules are left out on every firewall: a rule whose users are not any, and a Check Point rule with an access role among
  its sources or destinations. An access role is recognised by the object type in the stored management inventory of that
  domain, never by its name. A name not found there keeps its rule, marked "source type not verified".
- A Cisco rule list counts only for the interface the traffic enters or leaves.
- A pair is `BLOCKED` when every route is blocked, `OPEN_ROUTE` when at least one is not, `NO_ROUTE` when none reaches the
  destination, and `UNKNOWN` when Tufin failed or a deciding firewall came without rules. `UNKNOWN` is never turned into
  `BLOCKED`.

## Addendum, PO 2026-12-23: services must meet end to end

Real case given by the PO: the first firewall of a route permitted only ESP and IKE, the second only https, TCP 1453 and port
657. Both looked partly open, and nothing passed.

- For the service `any`, a route passes only services that every mandatory firewall permits. With none in common the route is
  `BLOCKED` with the reason `NO_COMMON_SERVICE`, and the rules of all its firewalls are shown.
- Services are compared by protocol and port from their definitions (the members Tufin gives for each rule), never by name. A
  drop rule above a permit takes its services out of that permit.
- When a missing definition decides the answer, the route is `UNKNOWN` with the reason `SERVICE_NOT_RESOLVED`.
- An open route names the common services.

## Open point for the PO

Read is limited to the roles holding both reads, and `operation_admin` holds neither policy read. As decided,
`operation_admin` can therefore save and run a query but cannot open the list or a result. Giving `operation_admin` the read is
one line in the action registry and needs the PO's word.
