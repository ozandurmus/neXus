# Fable architecture consultation: rule change jobs

Read `docs/design/RULE_CHANGE_JOBS_DESIGN_BRIEF_2026_12_26.md` first, then the files named in its section 4. All limits of its
section 5 hold. Plain English. No real host names, addresses or accounts.

Write the architecture and product design document. Decide; do not list options without a pick. Cover:

1. **Fit**: run the PO's Python scripts as they are in the script pod, or rebuild their method as a native Java job? Or a staged
   path? State which safety steps of the scripts must survive one to one (table: step, keep / change / drop, why).
2. **Placement**: Operations screen as the PO said, how it relates to the Policy cleanup runs and to the `change` module of Part W, without
   two parallel write paths. Which pod, database role and transport (CP management API over HTTPS or `mgmt_cli` over SSH; PAN XML API).
3. **Job model**: states of the job, batch and rule; the disable job and its delete follow-up; list input of UID / name / number (numbers move:
   how is a number made safe?); preview from the stored policy and live check; what approval binds; resume after a stop, restart
   or deploy; the outcome-unknown case.
4. **Screen**: list of jobs, the New dialog step by step, the review table, the live view (what is one line, how it streams, masking, what
   happens on a lost connection), pause / stop after this batch, results, delete follow-up, notifications. Give text wireframes.
5. **Settings editable before the run**: batch size, comment text, wait for install/push or not, and the rest; default, allowed range and
   reason for each limit.
6. **Backup and undo**: per rule copy, manager backup, revision; what undo means for disable and for delete on each vendor.
7. **Speed**: use the measurements. List each speed-up with the expected gain, the risk and the proof needed before use. Name what
   must not be made parallel.
8. **Roles and approval**: one or two persons, per action (disable, delete, publish/commit, install/push). Should install/push be in the first version?
9. **Delivery slices**: the smallest first slice that is useful, then the next ones; which can ship before the decision record because
   they only read; what is to be tested on a real manager and how without risk.
10. **Open decisions for the PO**: each as one plain question, your recommendation, exactly three pros and three cons.
11. What you would refuse to build, and errors or gaps you see in the scripts or in the brief.
