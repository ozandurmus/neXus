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

## Amendment 2026-12-24 -- ready-made rule queries

PO words given in chat on 2026-12-23 and recorded by the engineering session: the queries made by hand that day must be ready
in Overwatch as "Tufin Query", with the rule name and every other field visible.

1. **The request list grows by these read-only GETs and nothing else**, for a device chosen by the user (or the management
   domain or device group that holds its policy). `<start>` is a row offset; the client builds it, no caller does.

   | Request | Fixed parameters |
   | --- | --- |
   | `/securetrack/api/devices/{device}/rules` | `start=<start>`, `count=1000` |
   | `/securetrack/api/devices/{device}/network_objects` | `start=<start>`, `count=1000` |
   | `/securetrack/api/devices/{device}/services` | `start=<start>`, `count=1000` |

   At most three pages in parallel. A list is read until a page holds fewer than 1000 rows. A page is tried three times; a
   page that still fails, or a list that cannot be read completely, makes the firewall `NOT READ`. A partial list is never
   evaluated. Answers are kept in memory only, at most for consecutive firewalls of one policy holder, and dropped after
   evaluation.
2. **Four queries** over enabled permit rules: open from the internet, open to the internet, any-any, and by address. A rule
   that cannot be decided is listed as `NOT EVALUATED` with the reason; it is never dropped and never shown as safe.
3. **Interfaces.** The three lists carry no interface addresses. A firewall's own subnets, its outside interfaces and, where
   Tufin names none, the installed Check Point policy come from the Overwatch inventory, matched by exact name. A firewall
   without a match or without interface networks is `NOT READ` for the two internet queries.
4. **Surfaces.** The same run, audit and worker as above: the API under `/api/v2/access-path-reports/rule-queries` (AIView
   reads masked and never runs one) and `overwatch-cli tufin-query --type`, which reads firewall or policy names from standard
   input and follows the output rules of decision 5.

Field names of the three answers are taken from Tufin's published SDK and are not yet measured on the live server.

## Amendment 2026-12-24 -- path queries up to four at a time

The Product Owner in chat on 2026-12-24: ask in parallel, four at a time, if a measurement shows that the answer time does not
change. This replaces "Path queries run one at a time" of decision 1:

- The first path query of a run is sent alone, so a refused login reaches the server once. After it at most four path queries
  are in flight. One run at a time still holds the server, and the other GETs stay at three in parallel.
- Measured before, one at a time: 13 path questions, 16 seconds each on average, 5 to 30 seconds, no failure. The worker logs
  the time of every answer (`access_path_pair_time`, times only). If four at a time make the answers slower,
  `NEXUS_ACCESS_PATH_PARALLEL` on `ui2-worker` lowers the number without a new version.

## Amendment 2026-12-24 -- the interface list of a Cisco ASA

PO approval given in chat on 2026-12-24 and recorded by the engineering session. On several ASA firewalls the rule list carries
an access list without any interface, so the two internet queries answered `NOT READ` (`NO_ACCESS_LIST_BINDINGS`).

1. **The request list grows by this read-only GET and nothing else**, for a Cisco ASA chosen by the user. The path is built from
   the typed device id only.

   | Request | Fixed parameters |
   | --- | --- |
   | `/securetrack/api/devices/{device}/interfaces` | none |

   It is sent only when the rule list alone binds no access list to an interface, once per device and run. Limits, timeout,
   retry, answer cap, certificate pin and parallelism are those of the other Tufin reads.
2. **Binding.** Only the interface's name, `acl_name`, `direction` and `global` are read; no raw answer is stored or logged. An
   access list is bound to the interfaces whose `acl_name` is exactly its name, with their direction (`in`/`inbound`,
   `out`/`outbound`); `global` true binds it as a global list. An empty or other direction is not guessed.
   Measured 2026-12-25 on four real devices: the list writes `INSIDE` and `OUTSIDE`. `INSIDE` is read as inbound: all 67 real
   bindings are `access-group ... in` and none is `out` (`ASA_FGT_POLICY_SHAPE_MEASUREMENT_2026_11_14.md`). The meaning of
   `OUTSIDE`, seen on lists that look like VPN tunnel lists, is not proven; it binds nothing.
3. **Never open behind something unread.** A list no interface names stays unbound and its rules are left out with the existing
   reason. An interface list that cannot be read, is empty or names no access list leaves the firewall as before.
4. The firewall's line says that the binding came from the interface list, on the screen, in the export and in the command
   output (`accessListBindingsFrom`). Which interface faces the internet is decided as before from the Overwatch inventory.

## Amendment 2026-12-26 -- every rule of a policy

PO words given in chat on 2026-12-26 and recorded by the engineering session: "Tufin üzerinden tüm firewall politika paketlerinin
csvsini çekip hazırla" and "Api üzerinden tüm politika paketlerini Export et" (take every policy package from Tufin over its API).

- `overwatch-cli tufin-query --type ALL_RULES` lists every rule of the named firewalls and policy holders in order: permitting,
  denying, disabled and user rules. It judges nothing, so a vendor without rule semantics here is listed too.
- **No request is added.** It uses the rule, network object and service lists the rule queries already read, with the same
  limits, pin and parallelism.
- It is a command for a named actor, not a choice on the screen. The run is kept and masked for AIView like the other queries.
