# Task Executor / Automation module: operator-authored, ordered command runbooks per firewall (Backbox-style)

status: planned · target: 

Product Owner, 2026-09-22 (with Backbox screenshots as the reference shape): an in-product applet to write and run an ordered script of commands on any chosen firewall(s). Reference model from Backbox 'Automations': (1) Dynamic fields -- title, mandatory, type, default value, variable name, needs-encryption -- substituted as %%VAR%% in commands; (2) Task commands -- ordered rows with Type internal|remote|local, the command text, timeout (s), sleep (s), results/conditions (run-if-variable with AND/OR operator), hide output, save output to file (overwrite/append, permissions, add to file repository), set status (success/fail + message), queue/order; export/import/clone of a task; (3) Task report. Governance that must shape the design before implementation: AGENTS.md network action taxonomy -- every remote command is classified (CLASS_0 read vs write) and write-class steps need the RB.x-style gate and PO approval; secrets only through the credential store (never a %%PASSWORD%% literal in a task); reuse the existing worker transport (interactive shell, exec, fetch) and job engine (admission, lease, step attempts, audit) rather than a parallel executor; task packs should be signed/distributable per COMPLIANCE_CHECK_ENGINE.md D9. Natural first slice: read-only (CLASS_0) tasks with output saved as artefacts; write-class steps as a gated second slice.

2026-09-22: contract drafted (docs/design/TASK_EXECUTOR_AUTOMATION_CONTRACT.md, DRAFT - DO NOT FREEZE). Three PO decisions block implementation: (1) authoring surface - signed packs imported through an audited route vs an in-screen editor (the latter changes the 'no command originates in the browser' invariant and needs a decision record); (2) whether a write-class slice is wanted and under which approval; (3) no local/internal steps in slice 1. Slice 1 proposed: read-only gated packs, artefact outputs, job-engine execution, CLI task-run.

2026-09-22: contract FROZEN on PO directive 'write the contracts' with the recommendation as the design (packs imported through an audited route, read-only steps, no local steps); see docs/design/TASK_EXECUTOR_AUTOMATION_CONTRACT.md section 4 for the alternatives that would need a decision record.

2026-09-22 PO: steps are authored in the product under Operations (Backbox-style, step by step); decision record PO_DECISION_RECORD_2026_09_22_AUTOMATION_EDITOR_AND_SCRIPT_EXECUTION.md -- the editor chooses registered gated commands and fills their variable positions; read-only first; saved as the signed pack.

## 2026-10-17 -- project JSON compacted (size budget)

Title (full): Task Executor / Automation module: operator-authored, ordered command runbooks per firewall (Backbox-style)

2026-11-14 backlog truth: still open (P2, size L). Today: Operators cannot author/run command runbooks in the product yet; backups and failover cover core needs. Evidence: Contract frozen (TASK_EXECUTOR_AUTOMATION_CONTRACT.md); no executor/migration in ui2 or merged PRs

2026-12-24 backlog truth: waits for nobody (can be developed now). Contract frozen 2026-09-22 (read-only slice 1); no task-pack code found in ui2. Large item.
