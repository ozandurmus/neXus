## Common rules
- Read AGENTS.md first. Work only in this worktree; commit on its branch with English messages; never push, never open a PR, never deploy, never ssh, never reach HOST-A or any device. The ship runner ships this branch automatically once it has a commit, through the full pipeline (unit tests, preview e2e, security gate, prod e2e), so commit only finished, tested work.
- No new database migration unless the brief names its number. No change under deploy/, scripts/, tools/delivery/, security/, .github/, capability gate files or any *Allowlist.java: if the task seems to need one, stop and say so in the final report (the ship runner holds such branches anyway).
- No new or changed device command, gate row, frequency or command context.
- Follow the design: UI work in the alternative Estate view follows design/opus-bold/CONCEPT.md (`git show design/opus-1119:design/opus-bold/CONCEPT.md`) and the patterns already in ui2/frontend/src/estate (EstatePrimitives, estateTokens, an existing lens or screen as the model). Read-only screens; actions link to the standard view with `standard=1`. UNKNOWN or unreadable is never shown as OK; every count says what it counts; capped lists print "+N more"; every age is the age of the evidence.
- Synthetic test data only (FW-TANGO-04 style names, 192.0.2.x / 198.51.100.x addresses). No real hostnames, IPs, serials, usernames or bank names; build secret-shaped test values at runtime, never as literals (gitleaks).
- Product rule: warn, do not refuse, operator input on policy grounds (PO 2026-11-18).
- Tests never run on this Mac (PO decisions 2026-11-24 D6 and 2026-12-09): no gradle, vitest, npm test, pytest, tsc or local PostgreSQL here. Commit first, then run `python3 tools/delivery/hosta_test_run.py --repo . --commit HEAD --base origin/main` with the flags you need; it runs in HOST-A's ui2-test namespace and prints a sanitized summary. This tool is the only HOST-A access a lane has.
- Tests: UI changes `--tsc --vitest`; Java changes `--java scoped` (or `--tasks :<module>:test,:architecture-tests:architectureTest`); migration or persistence changes add `--integration`; tools/ changes `--pytest --governance`. New backlog items need project/java_product_plan.json backlog_classifications.
- DIR-10 (Ui2ArchitectureTest): no file under ui2/ outside build/node_modules/fixtures (tests and UI text included, .md excepted) may contain the words "pyth"+"on", "main."+"py", "conso"+"le/", "_runner"+".py" or "_collector"+".py". Write "script" or the file extension alone; build such strings by concatenation if a test truly needs one. For any change under ui2/ also run `cd ui2 && ./gradlew :architecture-tests:test --tests "*Ui2ArchitectureTest*"` before committing (auto ship 2026-11-22 17:08 failed on this).
- Derived files (validate check failed twice on 2026-11-23): a new tools/tests/test_*.py needs its row in docs/repo_inventory.csv (copy a neighbouring LIVE_TOOLING tests/ row, keep sort order); an edit of project/build_history.json needs `python3 tools/delivery/build_history_index.py`. For any change under tools/, project/ or docs/ run `python3 -m pytest -q tools/tests/test_live_tooling_discovery.py tools/tests/test_live_project_governance.py` before committing.
- Final report: what changed, files, tests and results, open issues, commit hashes.

## Migration numbers (PO 2026-11-23)
Never pick a Flyway version number yourself. If the task needs a new migration, get the number first with
`bash ~/Codo/ops-scripts/reserve-migration.sh <your lane name>` and use exactly the number it prints
(V<number>__<name>.sql). It is above main and every open lane, and it is the same number if you ask again.
Port, repair and continued lanes (class 50, 2026-12-10): if the branch already carries a migration whose number is not above
the highest V on origin/main, re-run reserve-migration.sh with YOUR lane name, git mv the file to the new number and update
every reference (comments, tests, allowlist notes). Flyway outOfOrder is off: an older number never deploys.

## Delivery model (PO decision 2026-11-24, docs/design/PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md)
- Your work is "done" only when the checks pass, not when you commit. Before your last commit run, on HOST-A through `python3 tools/delivery/hosta_test_run.py --repo . --commit HEAD --base origin/main`: the scoped Java tests for every module you touched (--java scoped), the governance tests (--governance), --tsc --vitest for frontend changes, and --integration for any migration or persistence change. A failing check you
  could not fix is reported in your final report, never hidden.
- Stay inside the paths your brief names. New migrations take the number from reserve-migration.sh; never renumber
  another lane's migration.
