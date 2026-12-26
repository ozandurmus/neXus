# Consultation brief 2026-12-26: rule change jobs (bulk disable and delete of firewall rules)

Status: DRAFT. Input for external review only. It authorizes no code, no migration, no device command and no write.

## 1. What the Product Owner asked for (2026-12-26, translated from Turkish)

- Under **Operations**, a screen to disable and delete rules in bulk, for Palo Alto (PAN) and Check Point (CP).
- The user presses New (+), chooses vendor, then device group / management domain and policy, pastes rule numbers, names or
  UIDs one per line, and gives the job a name.
- Overwatch first confirms that the right policy was chosen, checks the list and shows the rules. After approval the job
  starts as **disable** or as **delete**.
- If the disabled rules of a job are to be deleted later, one click in **that job** is enough: the same list runs again as delete.
- Every operation keeps a **backup** and a **log**.
- The commands go from the server to Panorama or the Check Point multi-domain manager. The user watches commands and answers
  **live, as on an SSH screen** (watch mode; not an interactive shell). Errors, intermediate commits and general notifications are
  shown. The user must never have to wonder whether the script works.
- The scripts hold static values for the intermediate commit size. They must be changeable **before** the job runs.
- Personal user names and passwords leave the scripts. The account comes from the Overwatch **credential store**.
- Friendly to use; output and progress at every point. "These scripts certainly work: assess how they fit us. I want to learn and
  arrange everything: methodology, improvement points." Also: can it be made **faster without breaking anything**?

## 2. The two scripts (read completely by the PO session; not in this repository)

Both: Python, HTTPS management API, input from a spreadsheet, dry-run by default, person types the number of rules to approve,
**never delete, never install/push**. Both append a campaign text to the rule's comment/description and keep the old text. Both
write a plan file before the first write, a write-ahead journal line before and after every rule, and a result workbook.

### 2.1 Check Point (`disable_rules_from_excel.py`, about 1800 lines)
1. Read-only login per domain (`login` with `domain`, `read-only: true`), `show-packages` full, then every access layer of the wanted
   packages with `show-access-rulebase` (500 per page, halved on a server error, with hits, falls back to no hits), inline layers followed.
2. Match by rule UID inside the named package. Outcomes: PLANNED, ALREADY_DISABLED, MANUAL_REVIEW (enabled but campaign text already
   there = somebody re-enabled it), DUPLICATE, NOT_FOUND, AMBIGUOUS, ERROR. Warnings: action is not Accept, rule calls an inline layer, layer
   shared with other packages, sharing not provable because other packages were not scanned.
3. Batches (default and maximum 100). Per batch and domain: a new read-write session with a name; per rule `show-access-rule`,
   compare a digest of all fields with the preview (changed = skipped), check that the layer is still linked to the package, then
   `set-access-rule` (`enabled: false`, `comments`), check the reply; an unclear reply is settled by a read; still unclear = `discard`.
4. `publish`, poll `show-task` every 3 s up to 600 s. FAILED = discard. UNKNOWN = stop and tell the person. Then **wait for the person to
   type "continue"** after a policy install done by hand (declared, not verified).
### 2.2 Palo Alto (`disable_rules_from_excel.py`, about 2400 lines)
1. `keygen`, device-group hierarchy, candidate (`action=get`) and running (`action=show`) rules of the device group, pre and post.
2. Match by exact **rule name**, then pin the UUID. Extra outcomes: ALREADY_DISABLED_PENDING, DESCRIPTION_TOO_LONG (1024 characters).
   Warnings: action not allow, child device groups affected, uncommitted change on the rule or structure of the rulebase.
3. Per batch (default and maximum 500): new login, pending-change check, commit-lock check, **config lock** on the device group, full
   re-read, then per rule: read, compare digest, `set` (`disabled`, `description`), read back.
4. Admin-scoped partial commit, poll the job, read the running config and prove each rule by UUID. Release the lock. Wait for the
   person to declare the push. At the end read running once more.
5. Open facts it states itself: the candidate is shared by all admins; the partial commit also carries earlier pending changes of the
   **same account**; a delete, add or move of another admin in the same rulebase may be included. A failed commit leaves the change
   in the candidate; no automatic revert.
### 2.3 The older pair (delete)
- CP `checkpoint_cleanup.py`: walks every package of every domain and deletes **all** expired and all disabled rules. PAN `main.py`: the same
  for one device group, then an **unscoped** `<commit/>` (all admins). Neither re-reads the rule before the delete, pins a UUID, takes
  a lock, keeps a restorable copy or follows a campaign list. The delete step of the new feature can NOT reuse them as they are.

## 3. Measured: the real PAN runs of the night of 2026-12-25 (from the journals; 19 runs with a commit, no failed rule)

| Fact | Value |
|---|---|
| Rules disabled and committed | 3,594 in 29 commits |
| Time spent on rule writes | 5,733 s; 1.3-1.8 s per rule (read before 0.3-0.4 s, set plus read back 1.0-1.4 s), strictly one after the other |
| Time spent in commits | 4,469 s; 85-336 s each |
| Commit time against batch size | not related: 500 rules 89 s and 90 s; 100 rules 233-240 s; 1 rule 93 s; it followed the hour (about 235 s before midnight, about 90 s after 00:50) |
| Batch size | the person raised it from 100 to 500 during the night |
| "Push declared" waits | 10 answered waits, 6 of them within 4-6 s, too short for a push to have been done in between (corrected after the consultations started: they read "14 waits, 9") |
| Rules skipped | 10 MANUAL_REVIEW, 5 DESCRIPTION_TOO_LONG, a few already disabled |

There are no run journals of the CP script. The size of its input lists was 351 and 1,636 rules.

## 4. What Overwatch has today (read the files, do not trust this list)

- `AGENTS.md` "Network action taxonomy": class 2-4 writes are prohibited except the ratified carve-outs. Precedent:
  `PO_DECISION_RECORD_2026_11_18_STATIC_ROUTE_CONFIGURATION_WRITES.md`.
- `POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` **Part W (DRAFT)**: the future write path, `ui2-change` pod, gates W-G1..W-G10, vendor flows.
- `PO_DECISION_RECORD_2026_12_18_POLICY_INSIGHTS_CLEANUP_WORKFLOWS.md` (RATIFIED), above all **Q1+Q21**: once a manual trial by an administrator with
  the scripts succeeded, the same operation with those same scripts may become an Overwatch operation, after its own decision record.
  Q5-Q7: 7 days between disable and delete, hit check. Cleanup runs exist (`policy_cleanup_run`, `PolicyCleanupRunService`, vendor script text).
- `OVERWATCH_MODULE_STRUCTURE_CONTRACT.md`, `SCRIPT_EXECUTION_CONTRACT.md` (scripts in their own pod with credential references),
  `PO_DECISION_RECORD_2026_09_22_SCHEDULED_DEVICE_WRITES_FROM_SCRIPTS.md`.
- Failover execution (worker/service `failover` packages) is the only shipped class 2 write: ledger, quarantine, kill switch.
- Check Point reads run over SSH with `mgmt_cli -r true` (local root); Panorama reads over the XML API. Policies are stored as
  snapshots (rule id, number, name, uuid, section, layer, hit counts). Manager backups exist in the Recovery module.
- Job transcripts exist as a finished document (`V97`, `JobTranscriptDrawer`); there is **no live view** yet.
- A pause switch for all manager reads is being shipped now (`manager_reads_pause`).
- aiview (masked persona) can never start or approve a write and sees masked values only.

## 5. Constraints that are not up for debate

- One frozen contract and one ratified PO decision record before the first write; each command literal approved by the PO.
- No secret in a log, a transcript, a command line, a browser or the repository. No Browser to device path; the live view is output only.
- An unclear result is never repeated automatically. No automatic rollback of a published change.
- The job acts only on its own pinned list (UID/UUID), never on "all disabled rules".
