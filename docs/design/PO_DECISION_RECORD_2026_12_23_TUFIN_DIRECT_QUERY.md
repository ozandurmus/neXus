# PO decision record -- 2026-12-23: Overwatch asks Tufin directly

## Status

RATIFIED -- PO APPROVED 2026-12-23. PO words given in chat and recorded by the engineering session.

## Context

- "Bana tufin entegrasyonu koy ben credentialleri tanıtayım, direk tufinle cross check yap tarzı sorulduğunda ... şifre user ve
  url ile api sorgusu atsın overwatch" (give me a Tufin integration, I enter the credentials; when someone asks to cross-check
  with Tufin, Overwatch sends the API query with that URL, user and password).

It extends `PO_DECISION_RECORD_2026_12_23_ACCESS_PATH_REPORT_TUFIN_BACKED.md`. Everything that record fixes and this one does
not name stays as it is.

## Decisions

1. **The request list grows by these read-only GETs and nothing else.**

   | Request | Fixed parameters |
   | --- | --- |
   | `/securetrack/api/topology/path` | `src`, `dst`, `service` = `any`, `tcp:<port>` or `udp:<port>`, `includeIncompletePaths=true` |
   | `/securetrack/api/devices` | none |
   | `/securetrack/api/rule_search/{device}` | `search_text=uid:<uid>`, `start=0`, `count=5` |
   | `/securetrack/api/devices/{device}/network_objects/{ids}` | at most 40 ids |
   | `/securetrack/api/devices/{device}/services/{ids}` | at most 40 ids |
   | `/securetrack/api/devices/{device}/network_objects` | `name=<name>`, `start=0`, `count=50` |
   | `/securetrack/api/devices/{device}/services` | `name=<name>`, `start=0`, `count=50` |

   Path and parameters are built from typed values only; no caller gives a path or a URL. The client has no method but GET.
   Path queries run one at a time, the other GETs at most three in parallel. Timeout, retry, answer cap, certificate pinning
   and "a refused login ends the run" are those of the earlier record.
2. **Fuller rows.** A result names the service asked, the rule's current number, uid and Tufin rule id, the negated flags and
   the members of source, destination and service (group, member, address or port, nesting path; at most 2000 members per rule,
   the total always shown). Per pair: the number of firewalls, the blocking rule and the permitting rules in firewall order.
3. **Never OPEN behind something unread.** A permit whose rule or whose object could not be read leaves the pair `UNKNOWN` with
   the reason.
4. **Input.** Besides the lists, pasted lines `source destination TCP 443` in any layout, one access per line, at most 200. A
   line that cannot be read is named by its number.
5. **Assistant sessions.** `overwatch-cli tufin-query`, run inside the cluster, reads access lines from standard input, queues
   the run through the same service code as the screen under a named actor that is written to the audit, waits for the general
   worker and prints JSON. It reads no credential and prints no server address, login or credential reference. Its output holds
   real firewall names, rule names and addresses and stays out of the repository.

## What this does not change

- Trace. Tufin is never an input to Trace and never closes an `UNKNOWN` there.
- The connection is off by default, and only `security_admin` sets it.
- AIView reads masked and never creates or runs a query. The command above is not an AIView surface.
- No network device is contacted, and no device command or gate row is added.

## Server behaviour relied on (measured 2026-12-23)

- `service=tcp:443` answers; a path query takes 5 to 90 seconds.
- `/devices/{id}/rules?uid=` answers 200 with an empty list for rules that exist, so it is not used; the rule search finds them.
- A rule lives on the management domain or device group, so `parent_id` is walked upwards until the rule is found.
- The object lookup by id can answer empty on Check Point domains for objects that exist; the object is then searched by name
  and matched by uid, else by its exact name.
- The rule number in a path answer can be older than the current one; the full rule's number is shown.
- A user rule has users that are not `any`, or a source or destination object of class `identity_role` or `access_role`, also
  nested in a group.
- For one protocol and port the answer holds the rules that match it, so the first matching rule without an application or URL
  limit decides.
