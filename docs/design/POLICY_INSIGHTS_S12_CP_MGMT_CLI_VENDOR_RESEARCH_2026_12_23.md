# Policy Insights cleanup step 12: Check Point `mgmt_cli` syntax, positioning and field limits, official vendor documentation research

**Status: RESEARCH RECORD (2026-12-23, sources read 2026-12-23). Not a contract, not a decision, not authority to run
anything.** It is the mandatory first deliverable of Step 12 (`policy_insights_cleanup__s12_vendor_script_w0_export`) in
`docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md` (FROZEN, PO 2026-12-18) and
`docs/design/PO_DECISION_RECORD_2026_12_18_POLICY_INSIGHTS_CLEANUP_WORKFLOWS.md` (Q1, Q2). Vendor covered: **Check Point
only**. Palo Alto has no research record yet, so no Palo Alto script is generated.

No device command was run and no device or host was reached. Sources are official Check Point publications only. A point
no page states is marked `UNKNOWN` (`AGENTS.md` "Vendor semantics law").

## 1. Sources read

| Id | Source | URL |
|---|---|---|
| CP-API | Management API Reference, version v2.2.1 (the site default), parameter data | https://sc1.checkpoint.com/documents/latest/APIs/data/v2.2.1/dynamic/apis.json |
| CP-EX | Same reference, published CLI examples | https://sc1.checkpoint.com/documents/latest/APIs/data/v2.2.1/dynamic/examples.json |
| CP-INTRO | Same reference, introduction (login, session, publish) | https://sc1.checkpoint.com/documents/latest/APIs/data/v2.2.1/introduction.html |
| CP-TIPS | Same reference, tips and best practices | https://sc1.checkpoint.com/documents/latest/APIs/data/v2.2.1/tips_best_practices.html |
| CP-OBJ | R81.20 Security Management Administration Guide, *Actions with Objects* | https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_SecurityManagement_AdminGuide/Content/Topics-SECMG/Actions-with-Objects.htm |
| CP-R82 | R82 Security Management Administration Guide (PDF), `dbedit` object names | https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SecurityManagement_AdminGuide/CP_R82_SecurityManagement_AdminGuide.pdf |
| CP-SK | sk40179, characters not allowed in object names | https://support.checkpoint.com/results/sk/sk40179 |

## 2. Findings

`HIGH` = stated in the source named. `MEDIUM` = composed from a documented parameter and the documented CLI notation,
with no example of that exact line.

| # | Command line | Source | Grade |
|---|---|---|---|
| S-1 | `delete access-rule` takes `layer` (name or UID) and one of `uid`, `name`, `rule-number`. Example: `mgmt_cli delete access-rule name "Rule 2" layer "Network"` | CP-API, CP-EX | HIGH (`uid` form MEDIUM) |
| S-2 | `set access-rule` takes the same identifiers and `enabled` (boolean, "Enable/Disable the rule"). Example of the command: `mgmt_cli set access-rule name "Rule 1" layer "Network" action "Ask" ...` | CP-API, CP-EX | HIGH (`enabled false` MEDIUM) |
| S-3 | Positioning: `new-position` on `set access-rule` is a number, `top`, `bottom`, or `above` / `below` "specific section/rule identified by uid or name". The CLI writes a nested value with a dot (`position.above "Last rule"` on `add access-rule`) | CP-API, CP-EX | `new-position.above` MEDIUM |
| S-4 | List parameters of `set access-rule` accept `.add` and `.remove` (`source`, `destination`, `service`) | CP-API | MEDIUM |
| S-5 | `set group` and `set service-group` accept `members.add` and `members.remove`. Examples: `members.add "New Host 2"`, `members.add "http"` | CP-API, CP-EX | `members.add` HIGH, `members.remove` MEDIUM |
| S-6 | `delete host`, `delete network`, `delete address-range`, `delete group`, `delete group-with-exclusion`, `delete service-tcp`, `delete service-udp`, `delete service-group` take `uid` or `name`. Each has an example with `name` | CP-API, CP-EX | HIGH |
| S-7 | Session: `mgmt_cli login ... > id.txt`, then `-s id.txt` on each call, then `publish -s id.txt` and `logout -s id.txt`. A call with no session logs in, runs, **publishes** and logs out. `login` takes `domain` (CLI `-d` on a Multi-Domain server); the session timeout default is 600 seconds | CP-INTRO, CP-API | HIGH |
| S-8 | "publish every 100 changes" | CP-TIPS | HIGH |
| S-9 | Values with spaces are written in quotation marks | CP-INTRO | HIGH |
| S-10 | "You can delete objects that are not used" | CP-OBJ | HIGH |

## 3. UNKNOWN (stays fail-closed)

| # | Point | What the export does |
|---|---|---|
| U-1 | **Maximum length and forbidden characters of a rule name and of a rule comment** | No command that writes a rule name or comment is generated: `add access-rule` (consolidation stage 1, catch-all narrowing) is **left out** and listed as `NEW_RULE_NOT_SCRIPTED`. The administrator writes the new rule by hand from the POL-01 plan. Those stages also carry settings Overwatch does not collect in full |
| U-2 | How `mgmt_cli` treats a quotation mark or backslash inside a value | A value holding `'`, `"`, `\` or a control character is left out (`VALUE_NOT_SAFE_TO_QUOTE`) |
| U-3 | Object name limits of the API (CP-R82 and CP-SK give `dbedit` / object-definition limits that CP-INTRO's own example, a host name with spaces, does not follow) | No object is created or renamed; existing names are quoted as stored |
| U-4 | What `delete` answers for a referenced object, and the effect of `ignore-warnings` | Only objects with no collected reference are deleted; `ignore-warnings` and `ignore-errors` are never set |
| U-5 | The exit status of a failed `mgmt_cli` call | The script does **not publish**. The administrator reads every answer, then publishes or discards by hand |
| U-6 | Whether rule numbers shift, and whether UID is the only stable identifier | Rules are addressed by `uid` and `layer`, never by number |
| U-7 | `--batch` file rules, `--version` value format, `-r true` together with `-d` | None of them is used |
| U-8 | Whether a plain `members` value replaces the whole list | Only `.add` and `.remove` are used |

## 4. Scope of the generated script

Commands: `set access-rule ... enabled false`, `delete access-rule`, `set access-rule ... new-position.above`,
`set access-rule ... source|destination|service.add|.remove`, `set group|service-group ... members.add|.remove`, and the
object `delete` commands of S-6. One value per command. No login, no publish, no policy installation. The script takes the
session file of the administrator's own login as its argument and stops when it is missing, so no call can run without a
session (S-7 autopublish).

The `MEDIUM` lines are the subject of the Q1 manual trial: the administrator is the first to run them.
