# Time / schedule objects on Cisco ASA and FortiGate: contract (expired, active, recurring)

## Status

**Status: DRAFT** - 2026-11-30. This document guides investigation only. It authorizes no implementation of the
semantics it leaves unresolved (section 9 and every row marked MEDIUM or UNKNOWN), and it is to be frozen only after
an independent review (AGENTS.md "Contract-status law", "Authority hierarchy" item 2). Written without device contact
and without reading any stored configuration text; the vendor sources were read on 2026-12-01. Product priority: PO
2026-11-30 23:25, item 3 ("Time / Schedule objects on firewalls: correct detection and evaluation in the application
(expired, active, recurring) for every vendor"). Backlog: `policy_collection_gaps__asa_fgt_schedule_contract` (this
draft) and `policy_collection_gaps__asa_fgt_schedule_build` (blocked until this document is FROZEN).

Until this document is FROZEN, the frozen readings stay in force unchanged: A0-ASA-8 ("time-ranged ACE -> UNKNOWN")
and A0-FG-5 ("`schedule` has no default") in `PATH_ANALYSIS_VENDOR_SEMANTICS_AMENDMENT_2026_11_14_ASA_FORTIGATE.md`,
and AF-4 of `ZONE_MATRIX_CONTRACT.md` "Amendment 2026-11-30".

## 0. Scope and what this document does not change

In scope: reading the ASA `time-range` objects and the FortiGate `firewall schedule onetime | recurring | group`
objects (and the device time-zone lines) that are already inside the stored configuration text, mapping them to the
existing `PolicySchedule` record, and what the rule time status (`PolicyRuleMetrics.time`), hygiene `expired`,
Policy Insights I9 and the rule viewer then show.

Out of scope and unchanged: any device command, gate row, frequency or command context; the zone matrix (AF-4 stays:
a time-limited ASA ACE or FortiGate policy is still a VIOLATION with `TIME_IGNORED`); path analysis and lookup (a
time-constrained rule stays UNKNOWN there, A0-ASA-8); Check Point and Palo Alto behaviour; the `extras` key name
(`time`) the mappers write (the zone matrix key mismatch C4 belongs to the zone matrix lanes); storage (no migration:
the snapshot is derived on read).

## 1. Repository facts

| ID | Fact | Where |
|---|---|---|
| F1 | The ASA policy text is the latest stored `more system:running-config` artefact (read kind `show_configuration`) of each enrolled ASA gateway, decrypted, parsed and mapped in memory, the text discarded. | `ui2/service/.../policy/LocalFirewallPolicyService.java:109-160`; command constant `ui2/worker/.../backup/asa/CiscoAsaPlan.java:42` |
| F2 | The FortiGate policy text is the latest stored configuration artefact: the top-level `show` ("every VDOM, non-default values"), with the sections `system global`, `system interface` and `system ha` replaced by their `show full-configuration` output when that read succeeds (best effort: a failed section is logged and the `show` text kept). | `LocalFirewallPolicyService.java:162-218`; `ui2/worker/.../configuration/ConfigurationCapabilityExecutor.java:207-260` (splice at `:242-258`); `ui2/worker/.../backup/fortinet/FortiGateExecutor.java:419` |
| F3 | ASA `time-range` and `clock` are top-level commands the parser names as non-policy and skips: they are in `NON_POLICY_TOP_LEVEL_COMMANDS`, fall to `currentBlock = "other"`, and their indented children (`absolute`, `periodic`) are not read. | `ui2/platform-core/.../policy/asa/AsaConfigPolicyParser.java:38-49` (`"clock"` at `:45`, `"time-range"` at `:46`), fallback `:444-450` |
| F4 | The ASA ACE parser reads the tail option `time-range <name>` once per ACE (a repeat makes the ACE unparsed) and keeps the name text. | `AsaConfigPolicyParser.java:757-785`, record field `:806` |
| F5 | The ASA mapper writes the raw time-range NAME (not an object id) as `extras.time` and creates no time object. | `ui2/platform-core/.../policy/asa/AsaPolicyMapper.java:289-292` |
| F6 | The FortiGate parser keeps the policy `set schedule` value as a scalar; tables `firewall schedule onetime`, `recurring` and `group` are VDOM tables that reach `finishTableEntry` and fall into its `default` branch (only named non-evaluated policy tables are kept), so they are read and dropped. Global-scope tables other than `system interface` (so `system global`, which carries `timezone`) are dropped before the switch. | `ui2/platform-core/.../policy/fortigate/FortiGateConfigPolicyParser.java:756` (schedule scalar), `:400-402` (global dropped), `:503-520` (default branch) |
| F7 | The FortiGate mapper writes the raw schedule NAME as `extras.time` unless it is exactly `always` (then no time constraint); a policy with no schedule line gets `extras.fgt-missing-default = [schedule]` (A0-FG-5). | `ui2/platform-core/.../policy/fortigate/FortiGatePolicyMapper.java:292-297`, `:459` |
| F8 | `PolicyRuleMetrics.time` reads `extras.time` and `extras.schedule` as object ids, looks each up in the snapshot objects, and returns `unknown` when an id has no RESOLVED object; a `time-group` recurses over members (union: any member `active` makes the rule `active`); a missing FortiGate schedule is `unknown`, never `always`. | `ui2/service/.../policy/PolicyRuleMetrics.java:14-44` |
| F9 | So today every ASA ACE with a `time-range` and every FortiGate policy with a schedule other than `always` reads time status `unknown` ("Schedule evidence is incomplete."), and I9 is NOT_EVALUABLE for it; pinned by tests. | `PolicyHygiene.java:211-215`; `PolicyInsights.java:273-276`; `ui2/service/src/test/.../policy/AsaFortiGateHygieneTimeAndHitDataPinsTest.java` (`aNamedScheduleWhoseObjectWasNotCollectedReadsUnknown`, `aTimeRangeWhoseObjectIsAbsentReadsUnknownNeverAlways`, `aTimeRangeDefinedInTheConfigurationIsNeverReadAsAlwaysEither`); `AsaA0ConformanceTest.java:41,391-395` |
| F10 | `PolicySchedule(kind, start, end, windows, timezone, timezoneKnown)`: kinds `one-time` / `recurring`, anything else `unknown`; `status` returns `upcoming` / `active` / `expired` / `always` / `unknown`; with `timezoneKnown=false` an end proves `expired` only 26 h after the end read in `timezone`; a recurring window whose start is after its end (crosses midnight) is `unknown`; a window's end is inclusive (`!isAfter(to)`); `expiring` = end within 14 days. `date()` accepts ISO offsets and the strict patterns `uuuu-MM-dd'T'HH:mm[:ss]`, `uuuu/MM/dd@HH:mm`, `d-MMM-uuuu H:mm[:ss]` (Locale.ENGLISH, STRICT); none of them is the ASA or the FortiGate shape. | `ui2/platform-core/.../policy/PolicySchedule.java:9-75` |
| F11 | Check Point (`worker/.../policy/CheckPointSchedule.java`) and Palo Alto (`PolicySchedule.panorama`, `:76-105`) already build `PolicySchedule` objects; Palo Alto uses `timezone "UTC", timezoneKnown=false`, and its active/upcoming reading is the UTC wall clock (only `expired` carries the 26 h margin). | `PolicySchedule.java:76-105` |
| F12 | Object ids are `PolicySnapshot.ref(parts...)`: a UUID over length-prefixed parts, exact and case-sensitive; the ASA mapper ids its objects `ref(snapshotId, kind, name)`. | `ui2/platform-core/.../policy/PolicySnapshot.java:213-216`; `AsaPolicyMapper.java:663` |
| F13 | The zone matrix bridge reads `extras.time` for Check Point and ASA and `extras.schedule` for the other vendors (FortiGate, the open part of C4); for ASA a present key is a dropped constraint "never an ended one", the value is not read. | `ui2/service/.../policy/ZoneMatrixPolicyBridge.java:692-699` |
| F14 | Other readers of `extras.time` read presence or treat values as object ids: Cutover `droppedKinds` (a value whose object is RESOLVED `any` is trivial), `ZoneMatrixOrderedLayerLookup:205`, `PolicyDomainIndex:101`, `PolicyPrivacy:56` (masked as refs), `PolicyQueryService:847` (rule `schedules` payload). | listed files under `ui2/service/.../policy/` |
| F15 | The rule viewer renders each schedule with `scheduleLabel` and marks an unknown device time zone as "(device timezone unknown)". | `ui2/frontend/src/screens/PolicyRuleViewer.tsx:37-39,417` |
| F16 | Measured 2026-11-14 (counts only): 1,271 bound ASA ACEs (1.6 %) on 10 of 12 units carry a `time-range`; 40 FortiGate policies in 4 VDOMs carry a schedule other than `always` (9 units, FortiOS 7.4). Definitions and clock/timezone lines were not counted. | `docs/design/ASA_FGT_POLICY_SHAPE_MEASUREMENT_2026_11_14.md:38,78` |
| F17 | The zone matrix rows the brief names: A7 and F7 are rows of `ZONE_MATRIX_ASA_FORTIGATE_AMENDMENT_PROPOSAL_2026_11_25.md:123,147` (not of the contract); AF-4 is in `ZONE_MATRIX_CONTRACT.md` "Amendment 2026-11-30", A.6. `ASA_FORTIGATE_POLICY_DESIGN_2026_11_14.md` (lines 111, 145, 206, 403) is DRAFT. | named files |

**F-answer (is everything needed already in the stored text?).**

- ASA: `time-range` blocks with their `absolute` / `periodic` children and the `clock timezone` / `clock
  summer-time` lines are top-level running-configuration commands. F3 proves the parser already meets `time-range`
  and `clock` lines in the same stored text it parses today (they are listed precisely so they are skipped). Reading
  them is a **parse-scope extension of a read already issued**: same command, same session, same timeout, same
  frequency; no new device command and no gate row. Whether `clock timezone` is printed when the zone is the default
  UTC is **not** stated by the vendor (U-5): an absent line is therefore read as "time zone not stated", never as UTC.
- FortiGate: `config firewall schedule onetime | recurring | group` are VDOM tables of the stored `show` text (F2,
  F6: they reach the table parser today and are dropped). `set timezone` lives in `config system global`, which is in
  the stored text in its `show full-configuration` form when the best-effort splice succeeded, else in its `show`
  form (non-default values only). Reading both is a **parse-scope extension of a read already issued**; no new
  command, no gate row, no frequency. Whether every stored artefact carries the spliced global section, and whether
  the predefined `always` / `none` entries are printed by `show`, is not known from the repository: the measurement
  (section 5, M-5, M-8) counts it. If the line is absent, that part is UNKNOWN; this contract proposes no device
  command for it.

## 2. Vendor semantics (official sources, read 2026-12-01)

Grades as in the A0 tables: HIGH = the quoted sentence states it for the product and version family the estate runs;
MEDIUM = a quoted statement that is indirect, from an older version or a sibling product, or needs an inference
spelled out in the row; UNKNOWN = no official sentence found (the exact question is in section 9).

**Quote verification.** Fortinet quotes were checked as exact, whitespace-normalised substrings of the raw HTML of the
page (fetched 2026-12-01). Cisco pages refuse non-browser clients (the same limitation the 2026-11-14 amendment
records); the Cisco quotes come from a verbatim page read through a fetch tool on 2026-12-01 and **must be
re-verified on the page itself by the freeze reviewer**, as A0 did. The ASA command-reference entry `time-range`
itself (T-Z book) could not be read (the page text is truncated before it); its rules are taken from the
configuration guide and the `absolute` / `periodic` entries.

### 2.1 Sources

| Key | Source | Version / page date |
|---|---|---|
| C-ABS | Cisco Secure Firewall ASA Series Command Reference, A-H Commands, `absolute` - https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/A-H/asa-command-ref-A-H/aa-ac-commands.html | Updated November 20, 2026 |
| C-PER | Command Reference, I-R Commands, `periodic` - https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/I-R/asa-command-ref-I-R/pa-pn-commands.html | Updated November 23, 2026 |
| C-OBJ | CLI Book 2, ASA Firewall CLI Configuration Guide 9.22, Objects for Access Control (Configure Time Ranges) - https://www.cisco.com/c/en/us/td/docs/security/asa/asa922/configuration/firewall/asa-922-firewall-config/access-objects.html | 9.22, Updated July 17, 2026 |
| C-ACL | CLI Book 2, 9.20, Access Control Lists - https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/access-acls.html | 9.20, Updated July 17, 2026 |
| C-CLK | Command Reference, A-H Commands, `clock timezone`, `clock summer-time` - https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/A-H/asa-command-ref-A-H/clf-crx-commands.html | Updated November 20, 2026 |
| C-TR | Command Reference, T-Z Commands, `time-range` - https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/T-Z/asa-command-ref-T-Z/m_ta-tk.html | NOT READ (page text truncated before the entry) |
| F-REC | FortiOS 7.4.4 CLI Reference, `config firewall schedule recurring` - https://docs.fortinet.com/document/fortigate/7.4.4/cli-reference/161573977/config-firewall-schedule-recurring | 7.4.4; no page date beyond the footer |
| F-ONE | FortiOS 7.4.4 CLI Reference, `config firewall schedule onetime` - https://docs.fortinet.com/document/fortigate/7.4.4/cli-reference/260188243/config-firewall-schedule-onetime | 7.4.4 |
| F-GRP | FortiOS 7.4.4 CLI Reference, `config firewall schedule group` - https://docs.fortinet.com/document/fortigate/7.4.4/cli-reference/289500442/config-firewall-schedule-group | 7.4.4 |
| F-GLB | FortiOS 7.4.4 CLI Reference, `config system global` (row `timezone`) - https://docs.fortinet.com/document/fortigate/7.4.4/cli-reference/339914554/config-system-global | 7.4.4 |
| F-TZ | FortiOS 7.4.4 CLI Reference, `config system timezone` - https://docs.fortinet.com/document/fortigate/7.4.4/cli-reference/492830718/config-system-timezone | 7.4.4 |
| F-H60 | FortiOS 6.0.0 Handbook, "Recurring schedules" - https://docs.fortinet.com/document/fortigate/6.0.0/Handbook/350205 | 6.0.0 (older than the 7.4 estate) |
| F-CTR | Container FortiOS 7.2.1 Administration Guide, "Schedules" - https://docs.fortinet.com/document/container-fortios/7.2.1/administration-guide/981441/schedules | 7.2.1, a different product (Container FortiOS) |

No FortiGate (FortiOS) 7.2 / 7.4 Administration Guide page on schedules was found (the candidate URLs returned other
articles); the rows that need it are MEDIUM or UNKNOWN.

### 2.2 Cisco ASA

| ID | Semantic | Source | Quote | Grade | Consequence here |
|---|---|---|---|---|---|
| SV-ASA-1 | An ACE with a time range is active only inside the range | C-ACL | "You can apply time range objects to extended and webtype ACEs so that the rules are active for specific time periods only." | HIGH | raises A0-ASA-8's MEDIUM for the rule-time-status reading only (path analysis unchanged) |
| SV-ASA-2 | A time range object is a start, an end and optional recurring entries | C-OBJ | "A time range object defines a specific time consisting of a start time, an end time, and optional recurring entries." | HIGH | one object per `time-range` block |
| SV-ASA-3 | `absolute` syntax and formats | C-ABS / C-OBJ | syntax `absolute [start time date] [end time date]` (C-OBJ; C-ABS lists `end` first); time "Specifies the time in the format HH:MM. For example, 8:00 is 8:00 a.m. and 20:00 is 8:00 p.m."; date "Specifies the date in the format, day month year; for example, 1 January 2006." | HIGH (keywords, 24-hour time, day-month-year order); MEDIUM (the exact printed form in `running-config`: hour padding and month-name case are not stated; examples show both "1 January 2006" and "1 january 2006") | strict grammar, section 3.3 |
| SV-ASA-4 | Year range | C-ABS | "The valid range of years is 1993 through 2035." / "Similarly, the maximum end time is 23:59 31 December 2035." | HIGH | a year outside 1993-2035 makes the object `unknown` |
| SV-ASA-5 | `absolute` without start / without end | C-ABS / C-OBJ | "If no start time and date are specified, the permit or deny statement is in effect immediately and always on." / "If no end time and date are specified, the associated permit or deny statement is in effect indefinitely." / "If you do not specify a start time, the default start time is now." | HIGH | missing start = `start null`; missing end = `end null` |
| SV-ASA-6 | `periodic` syntax and day keywords | C-PER | syntax `periodic days-of-the-week time to [ days-of-the-week ] time`; days "any single day or combinations of days: Monday, Tuesday, Wednesday, Thursday, Friday, Saturday, and Sunday."; "daily—Monday through Sunday", "weekdays—Monday through Friday", "weekend—Saturday and Sunday" | HIGH | day sets, section 3.3 |
| SV-ASA-7 | A second day makes one continuous span | C-PER / C-OBJ | `periodic monday 8:00 to friday 20:00` = "Every minute from Monday 8:00 a.m. to Friday 8:00 p.m."; "Note that you can specify a second day of the week only if you specify a single day for the first argument." | HIGH (span forward within one Monday-to-Sunday week, as the example); UNKNOWN (a span whose end day is earlier in the week than its start day, e.g. Friday to Monday) | decomposed into per-day windows; wrap over the week end -> `unknown` (U-2) |
| SV-ASA-8 | Several `periodic` lines | C-PER / C-OBJ | "Multiple periodic entries are allowed per time-range command." / "You can repeat this command to configure more than one recurring period." | MEDIUM (union is implied by "more than one recurring period", not stated as a rule) | windows are a union (as Palo Alto weekly members) |
| SV-ASA-9 | `absolute` bounds `periodic` | C-PER | "the periodic commands are evaluated only after the absolute start time is reached, and are not further evaluated after the absolute end time is reached." | HIGH | `kind recurring` with `start`/`end` and windows: `PolicySchedule.status` already checks start and end before windows |
| SV-ASA-10 | No `periodic` = always on (inside the absolute bounds) | C-PER | "access to the ASA as defined with the time-range command is in effect immediately and always on" (no periodic value entered) | HIGH | absolute only -> `kind one-time`, no windows |
| SV-ASA-11 | Deactivation delay | C-ACL | "Users could experience a delay of approximately 80 to 100 seconds after the specified end time for the ACL to become inactive." | HIGH | `expired` is a statement about stored intent; the wording says so (section 4) |
| SV-ASA-12 | A periodic window whose end time is earlier than its start time on the same day(s) (crosses midnight) | - | NOT STATED (examples end at 23:59) | UNKNOWN (U-1) | `unknown` |
| SV-ASA-13 | Clock the time range uses | C-PER | "The time-range feature relies on the system clock of the ASA; however, the feature works best with NTP synchronization." | MEDIUM (names the system clock; whether it compares against local time after `clock timezone` / `clock summer-time` is not stated) | time zone not proven: `timezoneKnown=false` (U-4, Q1) |
| SV-ASA-14 | `clock timezone` | C-CLK | syntax `clock timezone zone [-] hours [minutes]` (all models except Firepower 1000/2100 in Appliance mode: `clock timezone zone`); "Specifies the time zone as a string, for example, PST for Pacific Standard Time."; "Sets the number of hours of offset from UTC. For example, PST is -8 hours."; "The default time zone is UTC." | HIGH (syntax, offset meaning, default) | a fixed UTC offset can be derived from the line; the name string is display text only |
| SV-ASA-15 | `clock summer-time` | C-CLK | "If you do not specify any dates, the ASA uses the default date range for the United States: from 2:00 a.m. on the second Sunday in March to 2:00 a.m. on the first Sunday in November." / "The default offset is 60 minutes." | HIGH | a configured summer time means the offset is not fixed: no single `ZoneId` is derived (section 3.4) |
| SV-ASA-16 | Is `clock timezone` printed in `running-config` at the default UTC? | C-CLK | NOT STATED | UNKNOWN (U-5) | absent line = "not stated", never UTC |
| SV-ASA-17 | ACE naming a `time-range` that is not defined | - | NOT STATED | UNKNOWN (U-3) | rule reads `unknown`, never `always` |
| SV-ASA-18 | Name case | C-OBJ | "Object names are case-sensitive." (stated for objects; not stated for time ranges) | MEDIUM | irrelevant to the reading: identifiers are opaque, exact match only (AGENTS.md Identity law) |
| SV-ASA-19 | Window end minute inclusive or exclusive | - | NOT STATED | UNKNOWN (U-6) | the existing inclusive reading of `PolicySchedule` is kept; acceptance rows avoid the boundary minute |

### 2.3 FortiGate (FortiOS 7.4)

| ID | Semantic | Source | Quote | Grade | Consequence here |
|---|---|---|---|---|---|
| SV-FG-1 | Recurring `start` / `end` | F-REC | "Time of day to start the schedule, format hh:mm." / "Time of day to end the schedule, format hh:mm."; default column "Not Specified" | HIGH (format); UNKNOWN (default value, U-7) | strict `HH:mm`; absent line (the `show` text omits defaults) -> `unknown` |
| SV-FG-2 | Recurring `day` | F-REC | "One or more days of the week on which the schedule is valid. Separate the names of the days with a space."; options sunday ... saturday, none; default `none` | HIGH (options, default `none`) ; UNKNOWN (what `day none` means at run time, U-8) | absent `set day` = `none` -> `unknown` |
| SV-FG-3 | Recurring stop earlier than start | F-H60 | "If a recurring schedule has a stop time that is earlier than the start time, the schedule will take effect at the start time but end at the stop time on the next day." | MEDIUM (FortiOS 6.0 handbook; no 7.4 page found) | decomposed into two windows (section 3.5) |
| SV-FG-4 | Recurring start equal to stop | F-CTR | `always` "is defined as a recurring schedule that starts at 00:00 , ends at 00:00 , and repeats every day of the week." | MEDIUM for 00:00 = 00:00 meaning the whole day (sibling product); UNKNOWN for any other equal pair (U-9) | 00:00-00:00 = whole day; other equal pairs -> `unknown` |
| SV-FG-5 | One-time `start` / `end` | F-ONE | "Schedule start date and time, format hh:mm yyyy/mm/dd." / "Schedule end date and time, format hh:mm yyyy/mm/dd."; default "Not Specified" | HIGH (format); MEDIUM (24-hour clock: no am/pm field exists, so only a 24-hour reading is complete; M-7 confirms on stored data); UNKNOWN (default, U-7) | strict `HH:mm uuuu/MM/dd`; absent -> `unknown` |
| SV-FG-6 | One-time `start-utc` / `end-utc` | F-ONE | "Schedule start date and time, in epoch format." / "Schedule end date and time, in epoch format." | UNKNOWN (unit, and which field wins when both are set, U-10) | not read; a schedule carrying a `*-utc` line -> `unknown` until Q5 is decided |
| SV-FG-7 | `expiration-days` | F-ONE | "Write an event log message this many days before the schedule expires." (0-100, default 3) | HIGH | logging only: not mapped; the product keeps its own 14-day `expiring` |
| SV-FG-8 | Group members | F-GRP | "Schedules added to the schedule group." / "Schedule name." (string, max length 79) | HIGH (members are schedule names) | `time-group` with member refs |
| SV-FG-9 | Group combination | F-CTR | "You may also collect schedules into a schedule group to apply to a policy as a single item. A group can be used to create more complex schedules that include multiple ranges." | MEDIUM (union implied by "multiple ranges"; sibling product) | union (the existing `time-group` recursion) |
| SV-FG-10 | Whether a group may contain a group, and member kinds | - | NOT STATED on F-GRP | UNKNOWN (U-11) | a member that is itself a group -> `unknown` |
| SV-FG-11 | Predefined `always` | F-CTR | "always : This schedule always runs. It is defined as a recurring schedule that starts at 00:00 , ends at 00:00 , and repeats every day of the week." | MEDIUM (sibling product); the existing mapper reading (F7) is unchanged | see Q4 for a stored redefinition |
| SV-FG-12 | Predefined `none` | F-CTR | "none : This schedule never runs." | MEDIUM (sibling product) | `unknown` with a fixed reason until Q3 is decided |
| SV-FG-13 | Schedule decides when the policy is active | F-CTR | "A schedule is used to determine when a policy is active." | MEDIUM (sibling product; the 7.4 CLI pages describe fields only) | expired / upcoming / active statuses |
| SV-FG-14 | System time zone | F-GLB / F-TZ | `timezone`: "Timezone database name. Enter ? to view the list of timezone." (string, max length 63); `config system timezone`: "Database name of a timezone." | MEDIUM (that the value is an IANA tz database identifier is implied by "database name", not stated) | value kept for display; `ZoneId` only when it parses exactly (section 3.4) |
| SV-FG-15 | Clock the schedule uses | - | NOT STATED | UNKNOWN (U-4) | `timezoneKnown=false` (Q1) |
| SV-FG-16 | Name case and scope | F-REC / F-ONE / F-GRP | names "Maximum length: 31" | HIGH (length) | exact match within the policy's own VDOM only (Identity law; F6 assigns tables per VDOM) |

## 3. Mapping to `PolicySchedule`

### 3.1 Object model

- One `PolicyObject` per definition, id `PolicySnapshot.ref(snapshotId, "time-range", name)` (ASA) or
  `ref(snapshotId, "schedule", name)` (FortiGate, per VDOM snapshot): type `time` with a `PolicySchedule`, or type
  `time-group` with member ids (FortiGate groups). Status `RESOLVED` only when every line of the definition parsed under
  section 3.3 / 3.5; otherwise status `UNSUPPORTED` with `schedule = PolicySchedule.unknown()`.
- A name referenced but not defined gets an object with status `UNRESOLVED` (as the network objects do), so
  `PolicyRuleMetrics` reads `unknown`.
- `extras.time` then carries the object id instead of the raw name (F5, F7). The key stays `time`. Consumers reading
  only presence (F13, F14) are unaffected; Cutover already treats values as ids. The pin tests of F9 change with the
  build (section 7), each to the SCH row that replaces it.
- Matching is exact and case-sensitive (`ref` is exact, F12): `TR-Office` never resolves to `TR-OFFICE`. Two definitions
  with the same name in one parsed text (ASA) or in two FortiGate tables of the same VDOM are `AMBIGUOUS`: the object is
  `UNSUPPORTED` and every rule naming it reads `unknown`.

### 3.2 Which shapes map, which are `unknown`

| Shape | Maps to | Fixed reason when `unknown` |
|---|---|---|
| ASA `time-range` with only `absolute` (start and/or end) | `one-time`, `start`/`end` (null where omitted), no windows | - |
| ASA `time-range` with no child lines | `one-time`, start and end null -> status `always` (SV-ASA-5, SV-ASA-10) | - |
| ASA `periodic` lines (with or without `absolute`) | `recurring`, windows per 3.3, `start`/`end` from `absolute` | - |
| ASA periodic crossing midnight on the same day(s) | `unknown` | "periodic window crosses midnight (vendor semantics not stated)" |
| ASA periodic span whose end day is earlier in the week than its start day | `unknown` | "periodic span wraps the week end (vendor semantics not stated)" |
| ASA more than one `absolute` line, or any unread child line | `unknown` | "time-range line not read" |
| ASA date outside 1993-2035, or not in the strict grammar | `unknown` | "time-range date not in the documented format" |
| ACE names an undefined time-range | `unknown` (object `UNRESOLVED`) | "time-range not defined in the stored configuration" |
| FortiGate `onetime` with `start` and `end` in the strict grammar, no `*-utc` | `one-time`, `start`/`end` | - |
| FortiGate `onetime` missing `start` or `end`, or with `start-utc`/`end-utc` | `unknown` | "one-time schedule bound not stated" / "epoch bound not read" |
| FortiGate `recurring` with `day` (not `none`), `start`, `end` | `recurring`, windows per 3.5 | - |
| FortiGate `recurring` with `day none` or no `day`, `start`/`end` absent, or equal start/end other than 00:00 | `unknown` | "recurring schedule day or time not stated" |
| FortiGate `group` | `time-group` over member ids | a member undefined, unreadable or itself a group -> the group reads `unknown` (F8 recursion) |
| FortiGate policy `set schedule "always"` | unchanged: no `time` key, status `always` (F7) | see Q4 |
| FortiGate policy `set schedule "none"` | `unknown` | "schedule none (never-runs semantics not cited for FortiGate)" (Q3) |
| FortiGate policy without `set schedule` | unchanged: `fgt-missing-default`, `unknown` (A0-FG-5) | - |

A name that was present but did not resolve is **never** read as `always` (F8 already guarantees it; SCH-14 pins it).

### 3.3 Cisco ASA grammar (strict; anything else is `unknown`)

- Block: top-level `time-range <name>`; children are the indented lines up to the next top-level line.
- `absolute [start <time> <date>] [end <time> <date>]`, keywords in either order, each at most once.
- `<time>` = `H:mm` or `HH:mm`, hour 0-23, minute 00-59 (SV-ASA-3). `<date>` = `<d> <Month> <uuuu>`: day 1-2 digits,
  English full month name compared case-insensitively (month names are vendor keywords, not identifiers; both cases
  appear in the vendor examples), year 1993-2035. Resolver style STRICT (no 31 February).
- `PolicySchedule.date` needs one new strict pattern for this shape: `H:mm d MMMM uuuu` (with `parseCaseInsensitive`
  limited to the month field via a dedicated formatter), returning the same ISO-local text it returns today. No other
  ASA shape is accepted (no abbreviated month, no seconds, no `yyyy-MM-dd`).
- `periodic <days> <time> to [<day>] <time>`: `<days>` is one or more of `monday` ... `sunday` (case-insensitive
  vendor keywords), or exactly one of `daily` (1-7), `weekdays` (1-5), `weekend` (6-7); a second day only after a single
  first day (SV-ASA-7).
  - No second day, start <= end: one `Window(days, start, end)`.
  - No second day, start > end: `unknown` (U-1).
  - Second day after the first day in Monday-to-Sunday order (or the same day with start <= end): decomposed into
    `Window([d1], start, 23:59:59.999999999)`, `Window([d1+1 .. d2-1], 00:00, 23:59:59.999999999)` when non-empty,
    `Window([d2], 00:00, end)`. This is exact (SV-ASA-7: "Every minute from ... to ..."), keeps every window within
    one day, and needs no change to `PolicySchedule.status`.
  - Second day earlier in the week than the first, or the same day with end < start: `unknown` (U-2).
- Several `periodic` lines: union of their windows (SV-ASA-8, MEDIUM).

### 3.4 Time zone

- `PolicySchedule.status` with `timezoneKnown=false` already applies the 26 h margin to `expired` (F10). Because the
  clock each vendor compares against is not cited (SV-ASA-13, SV-FG-15), this draft maps **every** ASA and FortiGate
  schedule with `timezoneKnown=false` (Q1, recommended option A), so `expired` is claimed only 26 h after the end.
- `timezone` (the wall-clock zone used for the estimate and shown in the viewer):
  - ASA: a `clock timezone <name> [-]<h> [<m>]` line and **no** `clock summer-time` line -> `UTC+hh:mm` / `UTC-hh:mm`
    (a fixed offset `ZoneId`; the name string is not used, it is display text). Hours outside -12..+14 or minutes
    outside 0..59 -> `UTC`. A `clock summer-time` line, a name-only form (Firepower appliance mode), or no clock line
    -> `UTC` (U-5).
  - FortiGate: `set timezone <value>` read from the stored `system global` section; used only when the value parses
    exactly with `ZoneId.of` as a region id (no case folding, no alias table, no numeric index mapping); else `UTC`.
- New for ASA and FortiGate only (Q2, recommended option A): with `timezoneKnown=false`, `active` / `upcoming` are
  reported only when the answer is the same for every UTC offset from -12 h to +14 h (that is, no window boundary,
  start or end lies within that span of the wall-clock reading); otherwise `unknown`. This is where Check Point and
  Palo Alto stay unchanged (F11). Implemented in `PolicyRuleMetrics` by vendor, not in `PolicySchedule`.

### 3.5 FortiGate grammar (strict; anything else is `unknown`)

- Tables `config firewall schedule onetime`, `recurring`, `group` inside the VDOM scope of the parser (F6); one
  object per `edit <name>`; a `set` key that is not in the 7.4.4 table of its kind (F-ONE, F-REC, F-GRP), or that is in
  it but not read here, makes the object `unknown` ("schedule setting not read"); `color`, `fabric-object` and
  `expiration-days` are read and ignored (display, fabric sync and logging only). M-6 counts the unread keys.
- `onetime`: `set start <HH:mm> <uuuu/MM/dd>` and `set end ...`, the value being the whole remainder of the line
  (two tokens, optionally quoted). New `PolicySchedule.date` pattern `HH:mm uuuu/MM/dd`, STRICT. start > end ->
  `unknown` (the existing `status` rule).
- `recurring`: `set day` list of `sunday`..`saturday` mapped to ISO 7, 1..6; `set start` / `set end` `HH:mm`.
  - start < end: `Window(days, start, end)`.
  - start > end (overnight, SV-FG-3): for each day d, `Window([d], start, 23:59:59.999999999)` and
    `Window([d+1 mod 7], 00:00, end)`.
  - start = end = 00:00: `Window(days, 00:00, 23:59:59.999999999)` (SV-FG-4, MEDIUM).
  - other equal pairs: `unknown` (U-9).
- `group`: `set member <name> ...` -> member ids in the same VDOM; resolution by `PolicyRuleMetrics` recursion (F8). A
  member named `always` resolves to the predefined reading only if Q4 says so; otherwise a member that has no stored
  definition is `UNRESOLVED` and the group reads `unknown`.

### 3.6 Worked readings (synthetic)

| Stored definition (synthetic) | `PolicySchedule` | Status at 2026-12-01T12:00Z |
|---|---|---|
| ASA `absolute end 18:00 30 November 2026` | one-time, end 2026-11-30T18:00, tz UTC, known false | `unknown` (within 26 h of the end); `expired` from 2026-12-01T20:00Z |
| ASA `absolute start 08:00 1 January 2027` | one-time, start 2027-01-01T08:00 | `upcoming` |
| ASA `periodic weekdays 8:00 to 18:00` | recurring, window 1-5 08:00-18:00 | `unknown` (a boundary lies within the offset span) |
| ASA `periodic weekend 00:00 to 23:59` on a Tuesday | recurring, window 6-7 | `upcoming` (no boundary within the span) |
| FortiGate `onetime` start `08:00 2025/01/01` end `18:00 2025/06/30` | one-time | `expired` |
| FortiGate `recurring` day `monday`, start 22:00, end 06:00 | windows [1] 22:00-23:59:59.999999999, [2] 00:00-06:00 | per 3.4 |

## 4. Consumers after the change

| Consumer | Before | After | UNKNOWN stays when |
|---|---|---|---|
| `PolicyRuleMetrics.time`, rule viewer "Schedule" line (F15) | `unknown` for every named ASA time-range / FortiGate schedule | the mapped status; each schedule listed with `scheduleLabel` and "(device timezone unknown)" | the name is undefined, a line did not read, a shape in 3.2 is `unknown`, or the offset rule of 3.4 cannot decide |
| Hygiene `expired` ("Stored schedule has expired." / "... expires within 14 days.") | never for ASA / FortiGate | emitted when every alternative is expired (F8 union), 26 h after the end | as above; the finding "Schedule evidence is incomplete." stays for every `unknown` |
| Insights I9 | NOT_EVALUABLE for every time-limited ASA / FortiGate rule | PROVEN for stored intent when hygiene says `expired`; NOT_EVALUABLE ("Schedule evidence is incomplete.") otherwise | the wording keeps "stored" and, for ASA, may add: "the device stops applying an ended range up to about 100 seconds after its end" (SV-ASA-11) |
| Lookup / path analysis | time-constrained rule UNKNOWN (A0-ASA-8) | unchanged | always (this contract does not decide whether an inactive window means "rule skipped") |
| Zone matrix (AF-4, F13) | VIOLATION with `TIME_IGNORED` | unchanged; the bridge keeps ignoring the value for ASA and reads `schedule` for FortiGate until the C4 lane changes it | a later zone matrix amendment row would be needed to let an ended ASA / FortiGate range give `NOT_APPLICABLE` as Check Point and Palo Alto do (`ScheduleCheck.endedDate`); not proposed here |
| Cutover (`droppedKinds`) | `time` is a dropped constraint | unchanged (a resolved schedule object is not of type `any`) | - |

## 5. Measurement plan (counts only; the lane does not run it)

Stored data only, no device command, no value reproduced; the output is integers under keys matching `[a-z0-9_.]+`,
read through the aiview (masked) projection or a counts-only harness like the 2026-11-14 one. Per vendor and per unit
type, never per named device.

| ID | Count |
|---|---|
| M-1 | ASA snapshots, and bound ACEs, with a `time-range` reference (re-check F16) |
| M-2 | referenced ASA time-range names that have a definition in the same stored text; names referenced but not defined |
| M-3 | ASA definitions whose every child line parses under 3.3; failures by fixed reason (date shape, year range, midnight crossing, week wrap, unread line) |
| M-4 | ASA snapshots with a `clock timezone` line; with `clock summer-time`; with neither |
| M-5 | FortiGate VDOM snapshots with a policy schedule other than `always`; referenced names with a definition in the same VDOM; undefined |
| M-6 | FortiGate definitions per table that parse under 3.5; failures by fixed reason (missing start/end/day, `day none`, `*-utc` present, unknown key, nested group) |
| M-7 | FortiGate one-time values whose hour is 13-23 (confirms the 24-hour reading of SV-FG-5) |
| M-8 | FortiGate artefacts whose `system global` is the spliced full section; with a `set timezone` line; values that parse with `ZoneId.of` |
| M-9 | FortiGate VDOMs whose stored text defines `always` / `none`, and whether that definition is the all-days 00:00-00:00 shape |

Recommended route (Q6): the counters are added as coverage counts in delivery step S1/S2 (no guarded path, visible
through the existing masked coverage view) and read by the PO under aiview before the real-environment check; the
alternative is a PO-run extension of the step-0 harness under `scripts/measurement/`, which is a guarded path for
lanes.

## 6. Acceptance rows (all `PLANNED`; synthetic fixtures only)

Fixtures use names like `FW-TANGO-04`, ACL `ACL-OUTSIDE-IN`, ranges `TR-MAINT`, schedules `SCH-OFFICE`, and addresses
in 192.0.2.0/24 and 198.51.100.0/24; the probe instant is fixed in the test.

| ID | Given | Then |
|---|---|---|
| SCH-1 | ASA `time-range TR-MAINT` / ` absolute end 18:00 30 June 2025`, ACE uses it; FortiGate `onetime` ending `18:00 2025/06/30` | time status `expired`; hygiene `expired` finding; I9 PROVEN |
| SCH-2 | absolute / onetime start in the future (more than 26 h) | `upcoming`; no hygiene `expired`; no I9 |
| SCH-3 | one-time window containing the probe, both bounds more than 26 h away | `active` |
| SCH-4 | ASA `periodic weekend 00:00 to 23:59` probed on a Tuesday 12:00Z; ASA `periodic saturday 00:00 to sunday 23:59` probed on a Saturday 14:00Z | `upcoming`; `active` (every offset lands inside the Saturday-Sunday span; the first fixture is not used for `active` because its 23:59 end leaves the boundary minute of U-6 inside the offset span) |
| SCH-5 | ASA `periodic weekdays 8:00 to 18:00` probed 3 h from a boundary | `unknown` (offset rule 3.4); never `active` or `upcoming` |
| SCH-6 | ASA `periodic monday 8:00 to friday 20:00` | windows Mon 08:00-end of day, Tue-Thu whole day, Fri 00:00-20:00; Wednesday 12:00Z probe `active` |
| SCH-7 | ASA `periodic daily 20:00 to 06:00`; ASA `periodic friday 18:00 to monday 08:00` | `unknown` with the fixed reasons of 3.2 |
| SCH-8 | FortiGate `recurring` day `monday` start 22:00 end 06:00 | two windows (Mon 22:00-end of day, Tue 00:00-06:00); Tuesday 03:00 in the stated zone is inside a window |
| SCH-9 | ACE naming `TR-GHOST` that has no definition; FortiGate policy naming an undefined schedule | object `UNRESOLVED`; status `unknown`; never `always` |
| SCH-10 | FortiGate group `SCH-GRP` with members `SCH-OFFICE` (readable) and `SCH-BAD` (unknown key) | group `unknown` |
| SCH-11 | ASA or FortiGate schedule ended 10 h before the probe, `timezoneKnown=false` | `unknown`; the same schedule probed 27 h after the end is `expired` |
| SCH-12 | FortiGate policy `set schedule "none"` | `unknown` with the fixed reason (until Q3) |
| SCH-13 | FortiGate policy `set schedule "always"` and no stored definition of `always` | `always` (unchanged, F7) |
| SCH-14 | ACE naming `TR-Maint` while only `TR-MAINT` is defined | `unknown`; no case-folded match |
| SCH-15 | any rule whose schedule name is present but unresolved, unreadable or ambiguous (duplicate definition) | never `always`; hygiene "Schedule evidence is incomplete."; I9 NOT_EVALUABLE |
| SCH-16 | ASA `clock timezone FW-ZONE 3` and no summer time | `timezone` `UTC+03:00`, `timezoneKnown=false`; with `clock summer-time` added: `timezone` `UTC` |
| SCH-17 | ASA `absolute start 8:00 1 january 2006` and `... 1 January 2006` | both parse to the same start; `1 Jan 2006`, `2006-01-01` and year 2036 read `unknown` |
| SCH-18 | FortiGate `onetime` with `set start-utc` present | `unknown` (until Q5) |
| SCH-19 | ASA time-range with `absolute start ...` in the past and `periodic` lines | `recurring`; windows evaluated only between start and end (SV-ASA-9) |
| SCH-20 | Check Point and Palo Alto golden schedule tests | unchanged (no regression) |
| SCH-21 | zone matrix AF-4 fixture | unchanged: VIOLATION with `TIME_IGNORED` |

## 7. Delivery steps (after this document is FROZEN)

None touches a guarded path (`deploy/`, `scripts/`, `tools/delivery/`, `security/`, `.github/`, capability gate files,
`*Allowlist.java`). None touches `ZoneMatrixPolicyBridge` or `ZoneMatrixEvaluator` (the C4 key fix is the zone matrix
lane's file; this plan only changes the value in `extras.time`, which the bridge does not read for ASA).

| Step | Work | Files | Done when |
|---|---|---|---|
| S1 | Parse definitions: ASA `time-range` blocks and `clock` lines (removed from the skip set), FortiGate schedule tables per VDOM and `system global` `timezone`; typed records, fixed failure reasons, counts M-1..M-9 as parser counters | `AsaConfigPolicyParser.java`, `AsaPolicyConfig.java`, `FortiGateConfigPolicyParser.java`, `FortiGatePolicyConfig.java`; platform-core tests | parser tests for every grammar row of 3.3 / 3.5 green; no change to existing parser counters for texts without these lines |
| S2 | Mapper wiring: time / time-group objects with ids (3.1), `extras.time` = id, `PolicySchedule` factories for ASA and FortiGate (new strict date patterns only) | `AsaPolicyMapper.java`, `FortiGatePolicyMapper.java`, `PolicySchedule.java`; rewrite the F9 pin tests to SCH-1..19 | SCH-1..19 green at the `PolicyRuleMetrics.time` level; SCH-20 green |
| S3 | Metrics, hygiene and I9: offset rule of 3.4 for ASA / FortiGate in `PolicyRuleMetrics`; I9 / hygiene wording (stored intent, ASA end delay) | `PolicyRuleMetrics.java`, `PolicyHygiene.java`, `PolicyInsights.java` and their tests | SCH-1, -5, -11, -15 green at hygiene and I9 level; SCH-21 green |
| S4 | UI wording: schedule label for ASA time-range / FortiGate schedule, fixed `unknown` reasons shown, "(device timezone unknown)" kept; render-harness fixtures if the payload changes | `PolicyRuleViewer.tsx`, `PolicyInsightDetail.tsx`, `tests/fixtures/uitest/` | `tsc`, `vitest`, render harness green |
| S5 | Real-environment check by the PO (not a lane): counts M-1..M-9 under aiview, then a sample of time-limited rules compared against the operator's knowledge | - | PO record; status `REAL_ENV_VALIDATED` only after it |

## 8. Questions for the reviewer or PO

**Q1. Time zone of the comparison (both vendors).** Neither vendor states that the schedule is compared against the
configured local zone (SV-ASA-13, SV-FG-15).
- A (recommended): `timezoneKnown=false` always; the configured zone is used only as the wall-clock estimate and shown.
  Pro: fail-closed, `expired` stays provable with the 26 h margin. Con: `expired` appears one day late; near-boundary
  `active` / `upcoming` read `unknown`.
- B: treat the configured zone as known. Pro: exact statuses. Con: rests on an uncited semantic (Vendor semantics law).

**Q2. `active` / `upcoming` with an unknown zone (ASA / FortiGate only).**
- A (recommended): the offset rule of 3.4 (report only what every offset agrees on). Pro: never a wrong `active`. Con:
  daily windows read `unknown` most of the day; differs from Palo Alto.
- B: the Palo Alto reading (UTC or configured wall clock, labelled "(device timezone unknown)"). Pro: one rule for all
  vendors. Con: can show `active` for a closed window by up to 14 h.

**Q3. FortiGate `none`.** Cited only for Container FortiOS ("This schedule never runs.").
- A (recommended): `unknown` with the fixed reason until a FortiGate page or the PO real-environment check confirms.
  Pro: no uncited semantic. Con: a disabled-by-schedule policy is not flagged.
- B: a new kind `never` with a hygiene finding ("Schedule never runs"). Pro: useful finding. Con: changes
  `PolicySchedule` and the hygiene class set for all vendors; needs citation first.

**Q4. A stored redefinition of FortiGate `always`.** The mapper reads the name `always` as no constraint (F7).
- A (recommended): if the VDOM's stored text defines `always` and the definition is not every day 00:00-00:00, rules
  naming it read `unknown`; otherwise the current reading stays. Pro: closes the only path where a name alone decides
  `always`. Con: one extra rule in the mapper.
- B: keep the name shortcut unconditionally. Pro: no change. Con: a narrowed `always` would read as always on.

**Q5. FortiGate one-time `start-utc` / `end-utc`.** Unit and precedence are not stated (SV-FG-6).
- A (recommended): a definition carrying either `*-utc` line reads `unknown`; M-6 counts how often. Pro: fail-closed.
  Con: if FortiOS 7.4 `show` prints both forms for every one-time schedule, every one-time schedule reads `unknown`
  until cited.
- B: read `start` / `end` and ignore `*-utc`. Pro: works whatever `show` prints. Con: assumes the two forms agree.

**Q6. Where the counts are taken.**
- A (recommended): parser / mapper coverage counters in S1-S2, read under aiview. Pro: no guarded path, repeatable.
  Con: counts exist only after S1 ships.
- B: PO-run extension of the step-0 harness under `scripts/measurement/` before S1. Pro: numbers before code. Con:
  guarded path, PO time.

## 9. UNKNOWN list

| ID | Question (exact) | Effect while UNKNOWN |
|---|---|---|
| U-1 | Cisco ASA: how is `periodic <days> 20:00 to 06:00` (end time earlier than start, no second day) evaluated, and is it accepted? | `unknown` |
| U-2 | Cisco ASA: is `periodic friday 18:00 to monday 08:00` (end day earlier in the week) one span across the week end? | `unknown` |
| U-3 | Cisco ASA: what does an ACE do when it names a `time-range` that is not defined, and can such a configuration exist? | `unknown` |
| U-4 | Both: is the schedule compared against the configured local time (`clock timezone` / `clock summer-time`; FortiOS `set timezone`) or against UTC? | `timezoneKnown=false` (Q1) |
| U-5 | Cisco ASA: does `more system:running-config` print `clock timezone` when the zone is the default UTC? | absent line = zone not stated, `UTC` estimate, unknown |
| U-6 | Both: is the end minute of a window inclusive? | existing inclusive reading; boundary minute not asserted by any SCH row |
| U-7 | FortiOS 7.4: default `start` / `end` of `recurring` and `onetime` (the 7.4.4 table says "Not Specified"); does `show` omit them? | absent line -> `unknown` |
| U-8 | FortiOS 7.4: what does a recurring schedule with `day none` do? | `unknown` |
| U-9 | FortiOS 7.4: a recurring schedule with equal start and end other than 00:00 | `unknown` |
| U-10 | FortiOS 7.4: unit of `start-utc` / `end-utc` ("epoch format") and which of `start` / `start-utc` applies when both are set | `unknown` (Q5) |
| U-11 | FortiOS 7.4: may a schedule group contain another group? | `unknown` |
| U-12 | FortiOS 7.4: are the predefined `always` / `none` printed by `show`, and can they be edited? | M-9; Q3, Q4 |
| U-13 | Both: is a policy whose schedule is inactive skipped so the next rule is evaluated? | not used here; lookup / path analysis stay UNKNOWN |
| U-14 | Cisco ASA `time-range` command-reference entry (C-TR): name rules and usage guidelines, not readable through the fetch tool | the freeze reviewer reads it in a browser and either confirms or adds rows |

## Amendment 2026-12-13 (lookup horizon)

The Policy lookup and the Path analysis hops (which reuse the lookup) judge "expiring" with the stored expiring horizon
(Administration > Policy schedules, `policy-schedule-settings-set expiring_horizon_days=N`; 1 to 90 days, default 14), the
same value the rules list, the rules query, hygiene and Where-used use, read once per request; an unreadable setting is the
14-day default and never fails a read. The lookup answer states it as `expiringHorizonDays` (top level, next to
`schedulesAsOf`, and on each rule's `scheduleStates` entry); a Path analysis hop states it as `rule_time_expiring_horizon_days`.
The expired and unknown judgements do not depend on the horizon. Offline log analysis and cutover assessment evaluate historical
traffic without an instant and carry no horizon. Status line unchanged.
