# SecurityExpert — AI Development Protocol (detailed reference)

This document is a **detail reference**, not a second constitution. The
session-lifecycle, SESSION START/CLOSE schemas, movement types, and
reasoning-tier rules live in `AGENTS.md` and `AI_START_HERE.md` — do not
restate them here or anywhere else; this file covers only what has no other
home: the network-device command gate, approval boundaries, the HTML render
harness mechanics, and exact test-execution commands. This protocol applies
to any coding/reasoning agent working in this repository — Claude, Copilot,
ChatGPT, or a human — equally; tool-specific tier names live only in that
tool's own delta file (`CLAUDE.md`, `.github/copilot-instructions.md`).

## Test execution economy (mandatory)

Use one-shot, file-backed local test runs to prevent repeated token/credit burn:

- Full suite (parallel, the default local and CI validation path —
  `DEV.TEST.1`, 2026-09-06): `py -m pytest -q -n auto --dist worksteal >
  pytest_result.log 2>&1` (requires `pip install -r requirements-dev.txt`;
  ~44s on 16 cores vs ~110s serial on the same box; ~30s/4 workers on a
  16-core dev box's full 1958-test suite). `tools/delivery/pytest_one_shot.ps1` does
  this by default; pass `-Serial` (or `-n0`) as an explicit diagnostic
  override when isolating a single failure's traceback, never as the default
  full-suite validation path. A parallel run once hid a real shared-state
  leak (`scripts/render_uitest.py` left three `utils.html_export` payload
  builders rebound after use — a bare module rebind, not
  `monkeypatch.setattr`, so it silently outlived the call and leaked into
  whichever later `run_html_export()` shared its worker/process). That is
  fixed (`try`/`finally` restore in `scripts/render_uitest.py::
  _injected_builders`) and directly regression-tested regardless of worker or
  ordering (`tests/test_frontend_rendering_boundary.py::
  test_render_uitest_restores_the_builders_it_injects`) — a mandatory extra
  serial run is no longer required to catch that specific defect class.
- Read evidence from file (prefer Unicode read on Windows):
  `Get-Content pytest_result.log -Encoding Unicode -Tail 40`
- Re-run full suite only when source changes after that evidence.
- When the development runtime is already validated (workspace-standing
  fact, not a per-session check — `AGENTS.md` "Context/token discipline"),
  do not re-bootstrap PATH/interpreter repeatedly. Only apply minimal
  correction on an actual command failure and continue.

## Testing tiers

Tier 1: affected tests, syntax, security invariants.

Tier 2: affected subsystem/vendor regression.

Tier 3: full regression for shared-core changes, phase closure and release
candidates.

Do not run expensive real-device collection for UI-only or documentation work.

## CI validation policy (canonical — PO decision 2026-09-16 successor amendment)

`.github/workflows/validation.yml` implements the tiers above as fast,
classification, targeted, blocking, and full-regression jobs.
This is the one canonical statement of the policy; other files (`AGENTS.md`/
`CLAUDE.md`, `AI_START_HERE.md`, `AI_HANDOVER.md`) reference it rather than
restating it.

- **`validate`** (`pull_request`): the fast PR gate. Import/compileall
  sanity, the repository privacy gate, project-state consistency
  (`tests/test_architecture_convergence.py`), the build-history index
  check, a small fixed PR smoke/safety-regression set (credential
  redaction, the privacy gate's own tests, known safety gaps, the
  frontend-rendering shared-state-leak guard), and the whitespace/
  conflict-marker check. Deliberately **not** a path→test classifier —
  bounded feature PRs are expected to pay for this job, not the full suite.
- **`regression-scope`** (`pull_request`): uses a closed, auditable mapping.
  Documentation-only paths skip full regression; the approved bounded LDAP
  delivery selects its fixed targeted checks; major architecture/runtime paths
  select full regression. Unmapped paths and selector failures are visibly
  blocked, never skipped or silently broadened.
- **`targeted-regression`** (`pull_request`, selected bounded LDAP delivery):
  runs the fixed LDAP, CLI, platform-core, persistence, service-security,
  V25, architecture, and provenance-fixture checks. Its result is targeted
  evidence, not a claim that full regression passed.
- **Nightly full regression** (`schedule` on `main` and `workflow_dispatch`;
  never on a pull request or push): parallel jobs, 40 minutes each --
  `nightly-scripts` (cheap gates and the full pytest suite),
  `nightly-java-unit` (three module shards), `nightly-integration` (three
  shards, PostgreSQL 16), `nightly-frontend-check` (type check and build) and
  `nightly-vitest` (three shards). The last job, `full-regression`, states each
  part as passed, failed or not finished and fails unless all passed. The
  delivery ship runner writes one `ALERT NIGHTLY-CI` line a day when the latest
  scheduled run did not succeed (a warning, not a gate).
  `tools/delivery/nightly_regression.py` owns the split.

**Successor policy (Product Owner decision, 2026-09-16):** full regression is
mandatory for major architecture/runtime transformations. Bounded features and
corrections run affected-component tests plus architecture and privacy gates;
unexecuted full regression is `NOT_RUN`. The closed selector blocks unmapped
or failed selection visibly. The workflow has no `push:` trigger. Workflow run
`34020356372` remains one-time proof that the parallel command works on
GitHub-hosted infrastructure, not authorization for an unconditional PR gate.

**Post-merge YAML-syntax incident (2026-09-06, corrects an in-session
misdiagnosis, kept for context):** while iterating on the intermediate
designs above, every GitHub Actions check suite for commits on the working
branch — and, after one merge, for the merge commit on `main` itself —
completed with **zero jobs**. This was initially misdiagnosed as an
environment/automation-identity limitation preventing GitHub Actions from
scheduling pull_request/workflow_dispatch jobs on a non-default branch.
That diagnosis was **wrong**: the real cause, found by parsing the file
locally, was a genuine YAML syntax defect this movement's own "Report
worker topology" step introduced — an unquoted plain scalar containing a
bare `: ` inside an f-string label, which YAML parses as an illegal nested
mapping. A file that fails to parse cannot schedule a job under **any**
trigger, on **any** branch, regardless of who pushed it — which is exactly
the symptom observed and exactly why it looked identity/branch-related
until someone actually ran the file through a YAML parser. Fixed by
rewording the f-string; `tools/tests/test_ci_workflow_fast_pr_regression.py::
test_workflow_yaml_parses` (`pyyaml` dev dependency) now parses this file
on every test run specifically so a future syntax defect fails locally
before push, not silently in the cloud after merge.

A major PR runs the GitHub-hosted full regression before merge. A bounded LDAP
PR runs only its named targeted checks and reports full regression `NOT_RUN`.
Documentation-only PRs do not run full regression. A path not covered by the
closed mapping blocks visibly. Manual dispatch remains available.

Because there is no automatic push-to-main trigger, a PR that is
documentation-only has no full-suite CI safety net. If a `full-regression`
run fails, treat `main`'s integration baseline as unhealthy per `AGENTS.md`
"Mandatory build lifecycle": report it immediately, and do not merge
further feature PRs until the regression is understood or a PO explicitly
waives it for a proven infrastructure-only cause.

## Build size

Default build: one coherent objective, roughly 3–10 relevant source files,
focused tests and one preferred real-environment validation path.

A larger build is acceptable when producer/consumer consistency or shared-core
atomicity requires it; explain why before implementation.

Avoid bundling unrelated architecture, UI, collector and storage work.

## HTML render harness (mandatory for any UI / payload change)

Any build that changes `templates/index.html`, `templates/console.html`,
any `static/*.js` UI module (the composed script — see
`utils.html_export.SCRIPT_MODULE_FILENAMES`), `static/style.css`, or a payload
builder (`configuration_ui` / `compliance` /
`crypto` / `discovery` / `project_plan`) must show the render harness green
alongside the full suite **and the repository privacy gate**
(`AGENTS.md` "Project-state update rule"):

```
py -V:3.12 scripts/render_uitest.py --out <dir>
node tools/render-harness/check-render.mjs <dir>/output/index.html
# or, when Node/happy-dom is unavailable or broken (a real Chromium instead):
py -V:3.12 tools/render-harness/check_render_playwright.py <dir>/output/index.html
```

`check-render.mjs` needs real Node.js, not Bun, to run
(`render_harness_happydom_pin`, root-caused 2026-08-31): happy-dom executes
each Window's script inside a `node:vm` context, and Bun's `vm` module does
not implement that correctly — under Bun, `window.eval` comes back as
`undefined` (not a version issue: reproduces identically on every happy-dom
major from 16.x through the currently pinned 20.x) and even built-ins like
`Map`/`Error` resolve to `undefined` inside a script run there. The exact
same happy-dom version works correctly under real Node.js. `bun install` in
`tools/render-harness/` is still fine (only Bun's `vm` module is implicated,
not its package resolution) — just execute the check itself with `node`.

`tests/test_html_render_harness.py` runs all three checks (the JSON-validity
half needs no JS engine at all; the two headless-navigation halves each skip
cleanly when their own toolchain is absent — a JS runtime + happy-dom deps
for one, `playwright` + a resolvable Chromium for the other — preferring
`node` over `bun` to run the former, per the paragraph above). Both
navigation checks perform the same walk (parse, execute, click every nav
module + inner tab, assert no console error). Treat check-render.mjs as the
primary/faster check when its toolchain is healthy; check_render_playwright.py
is the fallback, not a replacement — keep both green when both toolchains are
available. `playwright install chromium` is a one-time setup step, same role
as `bun install` in `tools/render-harness/`.
The generated report is one inline `<script>` — if it fails to parse or throws
before the nav listeners attach, every button is dead while the page still looks
loaded (the `0.7.4a` failure). If the change touches a payload field or UI
module, also extend `tests/fixtures/uitest/` (see its README growth rule) so the
harness actually exercises the new path.

## Human / agent responsibility split

AI may perform coherent source edits and local tests. Git must expose exact
changes. Human performs or explicitly approves real-environment/network
acceptance and sensitive operational actions.

Avoid the workflow where the AI instructs the human to manually edit file after
file. Prefer agent changes + diff + tests + human validation.

## Network-device command gate

Before adding/changing a device command, document:

1. why it is required,
2. its `utils/action_taxonomy.py` class (0 read / 1 controlled recovery write /
   2 operational state change / 3 configuration write / 4 policy-remediation),
3. vendor/platform/shell/context,
4. timeout,
5. retry,
6. maximum execution frequency per endpoint,
7. existing-session reuse,
8. unsupported behavior,
9. secret-bearing output risk,
10. safe telemetry.

No new class 2, 3 or 4 command at the current product maturity, except the static
IPv4 route add/delete commands (with save/commit and inverse) admitted by
`PO_DECISION_RECORD_2026_11_18_STATIC_ROUTE_CONFIGURATION_WRITES.md` (RATIFIED) and the rule
disable, enable again, delete and create again commands (with commit or publish) admitted by
`PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md` (RATIFIED), and the further rule
writing commands of rule change jobs under
`PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE.md` (RATIFIED), each with
its own gate entry and the PO's literal sign-off per phase. A new class 1
command requires the recovery contracts in
`docs/design/RECOVERY_OPERATIONAL_WRITE_LEDGER.md` **and** an approved gate
entry — `RB.3b`'s `add backup local` is the only precedent. A parse-scope
extension of a command the collector already runs (same command, session,
timeout and frequency) is not a command addition and needs no gate entry;
`OP.0a`'s cluster-mode parse of the already-executed `cphaprob stat` is the
worked example.

## Approval boundaries

Generally allowed without additional approval after scope is accepted:
source edits, local unit tests, render-only validation, static analysis,
documentation and explicitly requested read-only local checks.

Require explicit human approval: dependency additions/upgrades, schema/storage
migration, destructive local-data operations, full-fleet collection when not
already requested, new network-access patterns, and Git PR creation/push/merge.
For Git, approval controls the decision, not who operates the CLI or GitHub UI:
after the Product Owner explicitly authorizes the named action, the agent
executes it and verifies the result without asking again. One concrete objection
is allowed; a repeated informed Product Owner instruction controls unless one of
the exact exceptions in `AGENTS.md` "Git authority and execution law" remains.

Prohibited at current maturity (taxonomy classes 2-4): firewall configuration
writes, policy install, commit, reboot/shutdown, forced failover,
interface/routing change, credential change and automatic remediation -- except
one static IPv4 route add or delete (with its save or commit) under
`PO_DECISION_RECORD_2026_11_18_STATIC_ROUTE_CONFIGURATION_WRITES.md`, and except
rule disable, enable again, delete and create again on Panorama or a Check Point
management domain (with its commit or publish, never install or push) under
`PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md`, and except the further rule
writing of rule change jobs (never install or push) under
`PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE.md`. Class 1
controlled recovery writes are permitted only through their existing contracts
and are never exposed on an HTTP surface.
