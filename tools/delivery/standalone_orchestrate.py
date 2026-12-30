#!/usr/bin/env python3
"""Standalone orchestration -- bounded parallel Codex development tasks, without the relay.

Product Owner, 2026-09-26: "Relay kaydı işini bırakalım ... tek küçük geliştirmeler için daha agile çalışsın. Var olan
relay yapısını da bozmayalım." This is an ADDITIONAL, lighter path next to `tools/delivery/orchestrator.py`; it does not
read, write or change relay files, orchestrator state or `docs/design/GOV_*` contracts. The Product Owner says which
mode a piece of work uses.

What it keeps from the orchestrator (imported, not re-derived): the Codex argv (`CodexAdapter`), the writable git
roots a commit on the lane needs, the linked frontend dependencies and the engineer toolchain PATH.
What it drops: SESSION_START/SESSION_CLOSE packets, the FROZEN-authority preflight, relay turn ownership.

Rules it enforces:
- Up to four parallel tasks by default (`start --max-parallel 1..6`); live relay movements count toward the limit.
- Ships are serialized under a state-directory lock, with a 45-minute wait limit.
- The worker commits on its own lane only; never pushes, deploys, touches HOST-A or contacts a device (stated in the
  prompt). Review, merge, deploy and live validation stay with the engineering session.

Usage:
  standalone_orchestrate.py start  --task <slug> [--model gpt-6.1-sol|gpt-6-luna|gpt-6-sol|gpt-6-astra] [--effort medium] [--network] --brief FILE|-
                                 (default model: gpt-6.1-sol)
  standalone_orchestrate.py status [--task <slug>]
  standalone_orchestrate.py wait   --task <slug> [--timeout 540]
  standalone_orchestrate.py result --task <slug>
  standalone_orchestrate.py stop   --task <slug>
  standalone_orchestrate.py clean  --task <slug>      (after merge: removes the worktree and the lane branch)
  standalone_orchestrate.py ship   [--task <slug>]    (fast-forward main to the lane if given, privacy gate, push origin +
                                                       hosta, deploy with retry, sync ui2-configuration, clean the task)
    Ship speed (2026-11-03): the merge waits for GitHub's checks (`--skip-checks REASON` is the emergency bypass); a branch
    whose every changed path is documentation/project-state text takes a docs-only fast path (privacy gate + gitleaks,
    PR, checks, merge; no preview, image build or deploy; `--no-fast-path`/`--full` opt out); `--early-pr` pushes and
    opens the PR before the preview so the checks run during it.
    Frontend fast path (2026-11-13): a branch whose every changed path is frontend source/tests/e2e under
    ui2/frontend (plus documentation) rolls out only ui2-service (the one module the ingress routes to), builds no
    Packet Analysis image and opens its pull request early; preview e2e, GitHub checks, the security gate on the
    service image, the rollback snapshot and the production e2e all stay. It is taken only when every other module
    already runs a commit that differs from this branch in frontend/documentation paths alone; anything ambiguous
    takes the full path. The ship prints the chosen path and why (`ship_path`). `classify --branch B
    [--check-deployed]` prints the same decision without shipping.
    E2e-runner-only changes (ui2/frontend/e2e, plus documentation, tooling and test sources) roll out no workload: the
    deploy still builds the e2e runner image, so the production e2e and the nightly CronJob run the new specs.
    Diff-driven deploy targets (Fable module-independence review 2026-12-02, step 1): every other code ship rolls out
    only the workloads its change reaches, read from ui2/MODULE_MAP.yaml (`deploy_plan`): the union of the changed
    modules' deploy_targets, the service whenever a UI folder or a service package changed, every target for a shared
    or unmapped path. Right before the rollout a read-only host probe adds every workload whose deployed commit is behind
    on a path that reaches it (a failed earlier deploy) and the general worker for a policy/backup target on the general
    fallback; an unreadable probe deploys every target. The frontend fast path is the case where that rule yields the
    service alone. module_deploy.py stays the authority on how each target is rolled. The ship log carries one
    `DEPLOY_TARGETS <n>/<all> <targets> | <why>` line per deploy (ship-runner.sh copies it to its log for
    daily-metrics.py: workloads rolled per deploy).
"""
from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestrator as orch  # noqa: E402  (reuse: git roots, frontend link, toolchains, pid liveness)
from orchestrator_providers import CodexAdapter  # noqa: E402
import pretest_scope  # noqa: E402  (ui2/MODULE_MAP.yaml loader: the deploy targets of a ship)
import hosta_ssh  # noqa: E402  (shared HOST-A SSH keepalive/timeout options; ship failure class 47)
import hosta_packet_analysis_image as image_build  # noqa: E402  (the closed list of image transfer faults)
import module_affinity  # noqa: E402  (module independence phase 2 step 2: the e2e tests of the touched modules)

REPO_ROOT = Path(__file__).resolve().parents[2]
HOME = REPO_ROOT.parent / f"{REPO_ROOT.name}-standalone"
STATE_DIR = HOME / ".state"
MODELS = ("gpt-6.1-sol", "gpt-6-luna", "gpt-6-sol", "gpt-6-astra")
# The host's bare repository and the account that owns it (docs/operations/HOST_A_RUNBOOK.md section 2): the SSH
# deploy account never writes it directly, so every push runs the receiving git as the tree owner.
HOST_BARE_REPO = "/opt/nexus.git"
HOST_RECEIVE_PACK = "sudo -n -u nexus git-receive-pack"
SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,48}$")

PREAMBLE = """You are a neXus engineer working on one small, well-defined change. Read AGENTS.md first (the project
constitution), then only the files the brief names and what they need.

Hard rules:
- This brief is the Product Owner's explicit authorization for LOCAL commits on this lane (AGENTS.md "Git authority
  and execution law"); push, PR and merge remain forbidden.
- Work only inside this worktree, on the current branch. Commit your work on this branch (one or a few commits, English
  messages ending with the line `Co-Authored-By: {model} (Codex)`). Do not push, open a PR, merge, or deploy.
- Never contact HOST-A or any network device; never run device commands; no credentials, real hostnames, addresses,
  serials or account names in code, tests, logs or messages (use RFC 5737 addresses and invented names in tests).
- A new device command needs a gate row (migration + gate_registry_fixture.yaml). Add gate rows ONLY when the brief
  lists them as Product Owner approved (exact endpoint/command); then add exactly those. If the work seems to need a
  device command the brief does not list, stop and say so in your final message instead of adding it.
- No new dependencies. English code, comments and UI text. Keep the diff to what the brief asks: never edit
  AI_HANDOVER.md, CURRENT_STATE.md, project/, docs/history/ or create/freeze contracts -- the engineering session owns
  project state.
- Never run `npm install`, `npm ci`, `npx <package>` downloads or delete node_modules: ui2/frontend/node_modules is
  already installed for you (use `npx tsc`, `npx vitest`, `npm run build`).
- A new table in a migration also needs `GRANT SELECT, INSERT, UPDATE, DELETE ON <table> TO ui2_app;` (see V72).
- Run the validation the brief lists (frontend: `cd ui2/frontend && npx tsc --noEmit -p . && npx vitest run && npm run
  build`, with `--cacheDir` / cache paths inside the worktree if node_modules is read-only; Java: the named
  `./gradlew` tasks) and `python3 tools/privacy/repository_privacy_check.py`. Fix what fails.

Standing HOST-A facts (context only; no worker access authorization):
- No SSH forwarding on HOST-A: AllowTcpForwarding no; never a jump server.
- Java/Gradle run only inside container images: kaniko build Jobs in ui2-build and the integration Job.
  Workers cannot run Gradle in the sandbox.
- Non-interactive SSH kubectl needs `export KUBECONFIG=$HOME/.kube/config`.
- Corporate CA is provided via ConfigMap `corp-ca`.
- In-cluster e2e runs as the masked aiview persona after every deploy; any 4xx on page/API requests fails it.
- Check Point gateway reads run via `bash -lc`, never on management servers (R82 login-profile fork loop).

Final message (plain text): files changed, tests added, the validation commands you ran with their pass/fail summary,
and anything you could not do or are unsure about.

--- BRIEF ---
"""


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# A concurrent fetch in another worktree of the same repository moves origin/main between this fetch's read and its
# update, and git answers "cannot lock ref ... is at X but expected Y" (2026-11-24: a merged ship never deployed).
_REF_RACE = re.compile(r"cannot lock ref|unable to update local ref")


def _git(*args: str, cwd: Path = REPO_ROOT, check: bool = True) -> str:
    for attempt in range(3):
        r = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, timeout=120)
        if r.returncode == 0 or not args or args[0] != "fetch" or not _REF_RACE.search(r.stderr):
            break
        time.sleep(3 * (attempt + 1))
    if check and r.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed: {r.stderr.strip()}")
    return r.stdout.strip()


# Transport errors of a push (2026-12-02: HTTP 408 / "RPC failed" / "remote end hung up" blamed the only item of a batch).
_PUSH_TRANSPORT = re.compile(r"HTTP (408|429|5\d\d)|RPC failed|remote end hung up|unexpected disconnect|Could not resolve host",
                             re.IGNORECASE)
_PUSH_BACKOFF = (10, 30, 60)


def _push_with_retry(*args: str) -> str:
    """git push with up to 3 retries (10/30/60 s) on transport errors; any other refusal is raised at once."""
    for attempt in range(len(_PUSH_BACKOFF) + 1):
        try:
            return _git("push", *args)
        except SystemExit as exc:
            if attempt >= len(_PUSH_BACKOFF) or not _PUSH_TRANSPORT.search(str(exc)):
                raise
            print(f"push failed on a transport error; retry {attempt + 1}/{len(_PUSH_BACKOFF)} in {_PUSH_BACKOFF[attempt]} s",
                  flush=True)
            time.sleep(_PUSH_BACKOFF[attempt])
    return ""


# GitHub answers that say "try again", not "refused" (2026-11-15: two "502 Bad Gateway" and one "Merge already in
# progress" stopped a ship although the checks had passed). Anything else is a real refusal and is never retried.
_TRANSIENT_MERGE_ANSWER = re.compile(
    r"HTTP\s*5\d\d|\b5\d\d\s+(?:Bad Gateway|Service Unavailable|Gateway Time-?out|Internal Server Error)"
    r"|Bad Gateway|Service Unavailable|Gateway Time-?out|Merge already in progress", re.IGNORECASE)
MERGE_RETRY_WAITS_S = (20, 40, 80)


def _merge_once(url: str, head: str | None = None) -> "subprocess.CompletedProcess[str]":
    """`gh pr merge --rebase`; when GitHub refuses with "can't be rebased", retry once with `--squash` and say so.

    2026-11-15: GitHub refused a rebase merge of a clean 84-commit branch with no cause found; the squash lands the
    same net change as one commit. `head` (2026-11-23): GitHub merges only if the pull request's head is still exactly
    that commit (`--match-head-commit`), the one the preview and the pre-merge security gate checked.

    `--admin` (PO 2026-12-23): `main` is locked to the owner's account and gh refuses even the bypass actor's merge
    without it. It also skips every GitHub-side required check, so our own checks before the merge (security verdict,
    CI wait) are the gate and must not be weakened."""
    pin = ["--match-head-commit", head] if head else []
    merge = subprocess.run(["gh", "pr", "merge", url, *pin, "--admin", "--rebase"], cwd=str(REPO_ROOT),
                           capture_output=True, text=True)
    if merge.returncode != 0 and ("can't be rebased" in merge.stderr or "cannot be rebased" in merge.stderr):
        print("rebase merge refused by GitHub (can't be rebased); retrying once with --squash", flush=True)
        merge = subprocess.run(["gh", "pr", "merge", url, *pin, "--admin", "--squash"], cwd=str(REPO_ROOT),
                               capture_output=True, text=True)
    return merge


def _pull_request_merged(url: str) -> bool:
    """True only when `gh pr view --json state,mergedAt` positively says MERGED; an unreadable answer is not merged."""
    return _pull_request_state(url) == "MERGED"


def _pull_request_state(url: str) -> str | None:
    """The pull request's state ("MERGED", "OPEN", "CLOSED") as GitHub answers it, or None when it cannot be read."""
    try:
        view = subprocess.run(["gh", "pr", "view", url, "--json", "state,mergedAt"], cwd=str(REPO_ROOT),
                              capture_output=True, text=True)
    except OSError:
        return None
    if view.returncode != 0:
        return None
    try:
        state = json.loads(view.stdout or "{}").get("state")
    except (ValueError, AttributeError):
        return None
    return state if isinstance(state, str) else None


def _change_is_on_main(head: str, base: str = "origin/main") -> bool:
    """True when the shipped commit's change is on `base`: the commit itself, or (a rebase merge rewrites commits) every
    commit of `base..head` has its patch already upstream (`git cherry` marks them `-`). Anything unreadable is False."""
    try:
        subprocess.run(["git", "fetch", "-q", "origin", "main"], cwd=str(REPO_ROOT), capture_output=True, text=True,
                       timeout=120)
        if subprocess.run(["git", "merge-base", "--is-ancestor", head, base], cwd=str(REPO_ROOT),
                          capture_output=True, text=True, timeout=60).returncode == 0:
            return True
        cherry = subprocess.run(["git", "cherry", base, head], cwd=str(REPO_ROOT), capture_output=True, text=True,
                                timeout=60)
    except (OSError, subprocess.SubprocessError):
        return False
    marks = [line[:1] for line in cherry.stdout.splitlines() if line.strip()]
    return cherry.returncode == 0 and bool(marks) and all(mark == "-" for mark in marks)


def _merge_landed(url: str, head: str | None) -> bool:
    """After a merge call that errored: did the merge happen anyway? GitHub's PR state answers first; only when GitHub
    cannot be read is the shipped tree looked for on main (2026-11-24: two merges landed while the call errored, the
    runner called them failed and re-queued them, and the merged commit was not deployed)."""
    state = _pull_request_state(url)
    if state is not None:
        return state == "MERGED"
    return bool(head) and _change_is_on_main(head)


def _merge_pull_request(url: str, head: str | None = None) -> "subprocess.CompletedProcess[str]":
    """Merge the pull request, surviving a GitHub hiccup, and never calling a merge that happened a failure.

    On a 5xx / "Bad Gateway" / "Merge already in progress" answer the merge may nevertheless have happened or still be
    running: re-read the state first; MERGED means carry on, otherwise retry after 20 s, 40 s and 80 s (three retries at
    most). After ANY other error (or an exception from the call) the state is asked once before the failure is
    declared: MERGED, or GitHub unreadable and the shipped change already on main, means the merge landed. A refusal
    is never retried."""
    try:
        merge = _merge_once(url, head)
    except OSError as exc:
        merge = subprocess.CompletedProcess(["gh", "pr", "merge"], 1, "", f"gh could not run: {exc}")
    retries = 0
    asked = False  # the state was read for the merge answer we hold now
    while merge.returncode != 0 and _TRANSIENT_MERGE_ANSWER.search((merge.stderr or "") + (merge.stdout or "")):
        asked = True
        if _merge_landed(url, head):
            print("merge answered with a transient error but the pull request is MERGED; continuing", flush=True)
            return subprocess.CompletedProcess(merge.args, 0, merge.stdout, "")
        if retries >= len(MERGE_RETRY_WAITS_S):
            break
        wait = MERGE_RETRY_WAITS_S[retries]
        retries += 1
        print(f"merge answered with a transient GitHub error; pull request not merged yet, retry {retries}/"
              f"{len(MERGE_RETRY_WAITS_S)} in {wait} s", flush=True)
        time.sleep(wait)
        try:
            merge = _merge_once(url, head)
        except OSError as exc:
            merge = subprocess.CompletedProcess(["gh", "pr", "merge"], 1, "", f"gh could not run: {exc}")
        asked = False
    if merge.returncode != 0 and not asked and _merge_landed(url, head):
        print("merge call failed but GitHub reports the pull request merged (or its change is on main); continuing",
              flush=True)
        return subprocess.CompletedProcess(merge.args, 0, merge.stdout, "")
    return merge


def _rebase_dropping_empty_commits(cwd: Path, branch: str | None = None, base: str = "origin/main") -> tuple[bool, int]:
    """Rebase onto `base`, dropping commits with an empty diff; returns (rebased cleanly, dropped count).

    2026-11-15: GitHub refused `gh pr merge --rebase` ("This branch can't be rebased") for a combined branch that
    carried an originally-empty commit, which a local rebase keeps. The branch's net change must stay identical."""
    target = branch or "HEAD"
    empties = 0
    for commit in _git("rev-list", "--no-merges", base + ".." + target, cwd=cwd).split():
        if subprocess.run(["git", "diff-tree", "--quiet", commit + "^", commit], cwd=str(cwd)).returncode == 0:
            empties += 1
    net_before = _git("diff", "--binary", base + "..." + target, cwd=cwd)
    cmd = ["git", "rebase", "--no-keep-empty", *(["--force-rebase"] if empties else []), base] + ([branch] if branch else [])
    rb = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if rb.returncode != 0:
        return False, 0
    if _git("diff", "--binary", base, target, cwd=cwd) != net_before:
        raise SystemExit("dropping empty commits changed the branch's net change; refusing to ship")
    if empties:
        print(json.dumps({"dropped_empty_commits": empties}), flush=True)
    return True, empties


def _explain_merge_failure(stderr: str) -> str:
    text = stderr.strip()[-300:]
    if "can't be rebased" in stderr or "cannot be rebased" in stderr:
        return (text + " | GitHub could not rebase-merge this branch. Likely causes: an empty commit (no changes) or a "
                "merge commit in origin/main..branch, or main moved after the last rebase. Check with "
                "`git rev-list --merges origin/main..<branch>` and `git log --stat origin/main..<branch>`.")
    return text


def _state_path(task: str) -> Path:
    return STATE_DIR / f"{task}.json"


def _load(task: str) -> dict:
    p = _state_path(task)
    if not p.exists():
        raise SystemExit(f"no standalone task {task!r}")
    return json.loads(p.read_text())


def _save(task: str, record: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    _state_path(task).write_text(json.dumps(record, indent=2))


def _phase(record: dict) -> str:
    """running while the process lives; then done (exit 0) or failed, from the exit code the wrapper wrote."""
    if record.get("phase") in ("stopped", "cleaned"):
        return record["phase"]
    if orch.pid_alive(int(record["pid"])):
        return "running"
    exit_file = Path(record["exit_file"])
    if not exit_file.exists():
        return "failed"
    return "done" if exit_file.read_text().strip() == "0" else "failed"


def _live_standalone() -> list[str]:
    if not STATE_DIR.is_dir():
        return []
    return [p.stem for p in STATE_DIR.glob("*.json") if _phase(json.loads(p.read_text())) == "running"]


def _live_orchestrator_movements() -> list[str]:
    state_dir = orch.DEFAULT_STATE_DIR
    if not Path(state_dir).is_dir():
        return []
    live = []
    for p in Path(state_dir).glob("*.json"):
        try:
            rec = json.loads(p.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        pid = rec.get("pid")
        if pid and orch.pid_alive(int(pid)):
            live.append(p.stem)
    return live


def cmd_start(args: argparse.Namespace) -> int:
    # Keep concurrent standalone starts from admitting more than the configured limit.
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with (STATE_DIR / "start.lock").open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _start(args)


def _start(args: argparse.Namespace) -> int:
    task = args.task
    if not SLUG.match(task):
        raise SystemExit("task must be a lowercase slug (letters, digits, dashes)")
    if args.model not in MODELS:
        raise SystemExit(f"model must be one of {MODELS}")
    if _state_path(task).exists() and _phase(json.loads(_state_path(task).read_text())) != "cleaned":
        raise SystemExit(f"task {task!r} already exists; use status/result/clean")
    busy = _live_standalone() + _live_orchestrator_movements()
    limit = getattr(args, "max_parallel", 4)
    if not 1 <= limit <= 6:
        raise SystemExit("--max-parallel must be between 1 and 6")
    if len(busy) >= limit:
        raise SystemExit(f"refused: parallel limit {limit} reached -- still running: {', '.join(busy)}")
    brief = sys.stdin.read() if args.brief == "-" else Path(args.brief).read_text()
    if not brief.strip():
        raise SystemExit("empty brief")

    _git("fetch", "-q", "origin", "main")
    base = args.base or "origin/main"
    base_sha = _git("rev-parse", base)
    worktree = HOME / task
    branch = f"sa/{task}"
    HOME.mkdir(parents=True, exist_ok=True)
    _git("worktree", "add", "-q", str(worktree), base_sha, "-b", branch)
    orch._link_frontend_dependencies(worktree, REPO_ROOT)

    run_dir = worktree / ".standalone"
    run_dir.mkdir(exist_ok=True)
    # keep the run files out of the worker's commits
    exclude = Path(_git("rev-parse", "--git-path", "info/exclude", cwd=worktree))
    exclude = exclude if exclude.is_absolute() else (worktree / exclude)
    exclude.parent.mkdir(parents=True, exist_ok=True)
    existing = exclude.read_text() if exclude.exists() else ""
    if ".standalone/" not in existing:
        exclude.write_text(existing + ("\n" if existing and not existing.endswith("\n") else "") + ".standalone/\n")

    prompt_path = run_dir / "prompt.txt"
    prompt_path.write_text(PREAMBLE.format(model=args.model) + brief, encoding="utf-8")
    log_path, exit_file = run_dir / "run.jsonl", run_dir / "exit_code"
    # Preserve the existing writable roots; worker prompts prohibit sandbox Gradle execution.
    extra_dirs = [orch._worktree_git_dir(worktree), orch._git_object_dir(worktree), Path.home() / ".gradle"]
    argv = CodexAdapter().build_argv(
        prompt_path=prompt_path, worktree=worktree, model=args.model, effort=args.effort,
        budget_usd=None, extra_dirs=extra_dirs, resume_session_id=None,
    )
    # No network for the worker unless asked (2026-09-26: a relay-path worker pushed its lane, opened a PR and ran
    # npm install): without network it cannot push, open PRs or install packages; the frontend dependencies are
    # linked; Java/Gradle validation belongs in container images.
    if not args.network:
        argv = [("sandbox_workspace_write.network_access=false" if a == "sandbox_workspace_write.network_access=true" else a)
                for a in argv]
    # CodexAdapter writes the last message under <worktree>/.nexus/; keep it there and create the directory.
    (worktree / ".nexus").mkdir(exist_ok=True)
    env = dict(os.environ)
    orch._add_engineer_toolchains(env)
    env.update(SA_PROMPT=str(prompt_path), SA_LOG=str(log_path), SA_EXIT=str(exit_file))
    # argv is passed as positional parameters ("$@"), never interpolated into the shell text.
    proc = subprocess.Popen(
        ["/bin/sh", "-c", '"$@" < "$SA_PROMPT" > "$SA_LOG" 2>&1; echo $? > "$SA_EXIT"', "standalone", *argv],
        cwd=str(worktree), env=env, start_new_session=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    record = {
        "task": task, "model": args.model, "effort": args.effort, "pid": proc.pid, "phase": "running",
        "worktree": str(worktree), "branch": branch, "base_sha": base_sha, "started_at": _now(),
        "log": str(log_path), "exit_file": str(exit_file),
        "last_message": str(worktree / ".nexus" / "engineer_last_message.txt"),
    }
    _save(task, record)
    print(json.dumps({"action": "started", "task": task, "pid": proc.pid, "branch": branch,
                      "worktree": str(worktree), "model": args.model}))
    return 0


def _last_activity(record: dict) -> str | None:
    log = Path(record["log"])
    if not log.exists():
        return None
    adapter = CodexAdapter()
    last = None
    for line in log.read_text(errors="replace").splitlines()[-40:]:
        s = adapter.summarize_line(line)
        if s:
            last = s
    return last[:200] if last else None


def cmd_status(args: argparse.Namespace) -> int:
    tasks = [args.task] if args.task else sorted(p.stem for p in STATE_DIR.glob("*.json")) if STATE_DIR.is_dir() else []
    rows = []
    for t in tasks:
        r = _load(t)
        phase = _phase(r)
        if not args.task:
            if phase == "cleaned":
                continue
            started = dt.datetime.fromisoformat(r["started_at"].replace("Z", "+00:00"))
            minutes = max(0, int((dt.datetime.now(dt.timezone.utc) - started).total_seconds() // 60))
            activity = " ".join((_last_activity(r) or "-").split())[:80]
            print(f"{t} {phase} {minutes}m {activity}")
            continue
        rows.append({"task": t, "phase": phase, "model": r["model"], "branch": r["branch"],
                     "started_at": r["started_at"], "last_activity": _last_activity(r)})
    if args.task:
        print(json.dumps(rows, indent=1))
    return 0


def cmd_wait(args: argparse.Namespace) -> int:
    r = _load(args.task)
    deadline = time.monotonic() + args.timeout
    while _phase(r) == "running" and time.monotonic() < deadline:
        time.sleep(10)
    print(json.dumps({"task": args.task, "phase": _phase(r), "last_activity": _last_activity(r)}))
    return 0


def cmd_result(args: argparse.Namespace) -> int:
    r = _load(args.task)
    wt = Path(r["worktree"])
    print(f"phase: {_phase(r)}")
    print("== commits")
    print(_git("log", "--format=%h %s", f"{r['base_sha']}..HEAD", cwd=wt, check=False) or "(none)")
    print("== diff stat (base..HEAD)")
    print(_git("diff", "--stat", f"{r['base_sha']}..HEAD", cwd=wt, check=False) or "(none)")
    print("== uncommitted")
    print(_git("status", "--short", cwd=wt, check=False) or "(clean)")
    msg = Path(r["last_message"])
    print("== worker final message")
    print(msg.read_text() if msg.exists() else "(none)")
    return 0


def cmd_stop(args: argparse.Namespace) -> int:
    r = _load(args.task)
    if _phase(r) == "running":
        try:
            os.killpg(int(r["pid"]), signal.SIGTERM)
        except ProcessLookupError:
            pass
    r["phase"] = "stopped"
    _save(args.task, r)
    print(json.dumps({"task": args.task, "phase": "stopped"}))
    return 0


def cmd_clean(args: argparse.Namespace) -> int:
    r = _load(args.task)
    if _phase(r) == "running":
        raise SystemExit("still running; stop it first")
    wt = Path(r["worktree"])
    if _git("status", "--porcelain", cwd=wt, check=False) and not args.force:
        raise SystemExit("worktree has uncommitted changes; review them or pass --force")
    unmerged = _git("log", "--format=%h", f"main..{r['branch']}", check=False)
    if unmerged and not args.force:
        raise SystemExit(f"branch {r['branch']} has commits not in main ({unmerged.split()[0]}...); merge or pass --force")
    _git("worktree", "remove", "--force", str(wt), check=False)
    _git("branch", "-D", r["branch"], check=False)
    r["phase"] = "cleaned"
    _save(args.task, r)
    print(json.dumps({"task": args.task, "phase": "cleaned"}))
    return 0


def _registry_fetch_failed(deploy_log: str) -> bool:
    """True when the main image build stopped only because a download broke off (a transient network fault; the closed
    list of hosta_packet_analysis_image.transfer_fault). Only what follows the deploy's own stop line is read."""
    for stop in ("STOP: build failed", "STOP: run_build.sh ended without Done."):
        _, found, after = deploy_log.partition(stop)
        if found and image_build.transfer_fault(after):
            return True
    return False


def _image_transfer_fault(deploy_log: str) -> bool:
    """True when the deploy failed on a transfer fault in an image build: the main image, or a required side image
    (hosta_side_images.py prints the closing line after that builder's own retries)."""
    side = re.search(r"(?m)^%s [a-z-]+$" % image_build.TRANSFER_FAULT_WORD, deploy_log)
    return side is not None or _registry_fetch_failed(deploy_log)


def _nothing_applied(deploy_log: str) -> bool:
    """True only when the deploy script itself says it stopped before any change (run_build.sh and hosta_deploy.sh print
    the whole line "no changes applied") and no module result line exists. Anything else is not certain."""
    lines = deploy_log.splitlines()
    return "no changes applied" in lines and not any(line.startswith('{"module":') for line in lines)


def _deploy(skip_security: str | None = None, targets: tuple[str, ...] | None = None,
            packet_analysis_image: bool = True, script_exec_image: bool | None = None) -> None:
    """tools/delivery/hosta_deploy.sh with its exit-4 retry (a job in flight), then ui2-configuration set to the service image.

    `targets` (frontend fast path: ("service",); otherwise select_deploy_targets) rolls out only those modules; the
    others keep their image, so the ui2-configuration sync is skipped unless configuration is one of them.
    `packet_analysis_image=False` builds no Packet Analysis image (NEXUS_BUILD_PACKET_ANALYSIS_IMAGE=0) and
    `script_exec_image=False` (default: the same as packet_analysis_image) no script execution image; the security gate
    then scans what was built."""
    log = STATE_DIR / "last_deploy.log"
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    registry_retries = 2
    env = dict(os.environ)
    if script_exec_image is None:
        script_exec_image = packet_analysis_image
    if not packet_analysis_image:
        env["NEXUS_BUILD_PACKET_ANALYSIS_IMAGE"] = "0"
    if not script_exec_image:
        # The frontend fast path rolls out the service only: no script execution image either. A diff-driven target
        # list builds each side image only when its workload (packet-analysis, script-runner) is a target.
        env["NEXUS_BUILD_SCRIPT_EXEC_IMAGE"] = "0"
    for _ in range(30):
        with open(log, "w") as out:
            command = ["bash", "tools/delivery/hosta_deploy.sh"]
            if targets is not None:
                command += ["--targets", " ".join(targets)]
            if skip_security is not None:
                command += ["--skip-security", skip_security]
            rc = subprocess.run(command, cwd=str(REPO_ROOT), stdout=out, stderr=subprocess.STDOUT, env=env).returncode
        if rc in (1, 5) and registry_retries and _registry_fetch_failed(log.read_text(errors="replace")):
            # The image build could not download a base-image layer (2026-10-18: the quay.io CDN failed the same
            # nodejs base layer on two deploys). Nothing was rolled out; the build is retried as is.
            registry_retries -= 1
            print(json.dumps({"deploy": "retry", "reason": "base image layer download failed"}), flush=True)
            time.sleep(60)
            continue
        if rc != 4:
            break
        time.sleep(25)
    tail = log.read_text(errors="replace").strip().splitlines()[-3:]
    # The deploy's own phase timings (numbers only) belong in the ship log: until 2026-11-13 they stayed in last_deploy.log
    # and the 33-minute ship could not be broken down from the ship logs.
    for line in log.read_text(errors="replace").splitlines():
        if re.fullmatch(r"TIMING [a-z_0-9]+ [0-9]+", line):
            print(line, flush=True)
    # The hold for a running rule change job (G3062); hosta_deploy.sh may have echoed a line more than once.
    for line in dict.fromkeys(log.read_text(errors="replace").splitlines()):
        if line.startswith(("Module waiting for rule change", "WAIT rule-change", "ALERT rule-change")):
            print(line, flush=True)
    from tools.security.security_host import safe_summary
    security_passed = False
    snapshot_ids = set()
    for line in log.read_text(errors="replace").splitlines():
        if line.startswith('{"snapshot":'):
            try:
                snapshot_id = json.loads(line)["snapshot"]
            except (ValueError, KeyError, TypeError):
                raise SystemExit("release snapshot summary malformed; ship stopped") from None
            if not isinstance(snapshot_id, str) or not re.fullmatch(r"\d{8}T\d{12}Z_[a-f0-9]{12}", snapshot_id):
                raise SystemExit("release snapshot id invalid; ship stopped")
            if snapshot_id not in snapshot_ids:
                print(json.dumps({"snapshot": snapshot_id}), flush=True)
                snapshot_ids.add(snapshot_id)
        if line.startswith('{"passed":'):
            try:
                summary = safe_summary(line)
                print(json.dumps(summary), flush=True)
                security_passed = summary["passed"]
            except RuntimeError:
                raise SystemExit("security gate summary malformed; ship stopped") from None
    if rc != 0:
        # The fixed word right after the exit code: shipq3.sh blames nobody for a broken download.
        text = log.read_text(errors="replace")
        fault = " " + image_build.TRANSFER_FAULT_WORD if _image_transfer_fault(text) else ""
        # Likewise: shipq3.sh rolls nothing back and queues no revert for a deploy that never changed anything.
        if not fault and _nothing_applied(text):
            fault = " NOTHING_APPLIED"
        raise SystemExit(f"deploy failed (rc={rc}){fault}; see {log}: " + " | ".join(t[:160] for t in tail))
    if len(snapshot_ids) != 1:
        raise SystemExit("one release snapshot required; ship stopped")
    not_configured = '"security_gate":"not_configured"' in log.read_text(errors="replace")
    if not_configured:
        print(json.dumps({"security_gate": "not_configured"}), flush=True)
    if skip_security is None and not security_passed and not not_configured:
        raise SystemExit("security gate success missing; ship stopped before configuration sync")
    if targets is not None and "configuration" not in targets:
        # The runner-image-only build names a target that run_build.sh drops: nothing was rolled.
        rolled = [] if targets == E2E_IMAGE_ONLY_TARGETS and not packet_analysis_image else list(targets)
        print(json.dumps({"deploy": "ok", "summary": [t[:160] for t in tail], "targets": rolled,
                          "configuration": "not part of this deploy; keeps its image"}))
        return
    if targets is not None and "service" not in targets:
        # The sync copies the SERVICE image onto ui2-configuration. A diff-driven deploy can roll configuration without
        # the service (module map, 2026-12-02): module_deploy.py already gave configuration the new image, and copying
        # the service's older image back would undo that.
        print(json.dumps({"deploy": "ok", "summary": [t[:160] for t in tail], "targets": list(targets),
                          "configuration": "rolled by module_deploy.py; no service image sync (service not a target)"}))
        return
    host = (Path.home() / ".config" / "nexus" / "hosta").read_text().splitlines()[0].strip()
    sync = ('export KUBECONFIG=$HOME/.kube/config; '
            'IMG=$(kubectl -n ui2 get deploy ui2-service -o jsonpath="{.spec.template.spec.containers[0].image}"); '
            'C=$(kubectl -n ui2 get deploy ui2-configuration -o jsonpath="{.spec.template.spec.containers[0].name}"); '
            'kubectl -n ui2 set image deploy/ui2-configuration $C=$IMG >/dev/null && '
            'kubectl -n ui2 rollout status deploy/ui2-configuration --timeout=240s | tail -1')
    r = subprocess.run(["ssh", *hosta_ssh.HOSTA_SSH_OPTIONS, host, sync], capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise SystemExit("ui2-configuration image sync failed")
    print(json.dumps({"deploy": "ok", "summary": [t[:160] for t in tail], "configuration": r.stdout.strip()}))


# --- Docs-only fast path (PO 2026-11-03) -------------------------------------------------------------------------
# A branch whose every changed path is documentation or project-state text has no runtime effect: the preview
# (isolated candidate build + e2e), the image build and the production deploy exercise nothing it can change.
# The classification is deliberately closed and conservative: anything not named here -- ui2/, tools/, scripts/,
# deploy/, utils/, tests, migrations, configuration, workflows, history/, relay/ -- sends the ship down the full path.
DOCS_ROOT_SUFFIXES = (".md",)                    # top-level files only (AGENTS.md, CURRENT_STATE.md, AI_HANDOVER.md, ...)
DOCS_TREE_EXTENSIONS = {                         # prefix -> extensions that are text/media for people, never executed
    "docs/": (".md", ".txt", ".csv", ".png", ".svg"),
    "project/": (".md", ".json"),
    "roles/": (".md",),
    ".github/": (".md",),                        # agent instructions and prompts only; workflows are .yml and stay full
}
# Excluded even though they sit under an allowed prefix: the image build copies the mockups, and deploy_info.json is
# generated per deploy (it is gitignored; listing it here keeps a forced add from sneaking through).
DOCS_EXCLUDED = ("docs/design/ui2_mockups/", "project/deploy_info.json")
# project/*.json files the runtime image bakes in (ui2/Containerfile): merging them without a deploy leaves the
# running Project Plan panel on the previous snapshot until the next code deploy. Reported, not blocked.
IMAGE_BAKED_PROJECT_FILES = ("project/roadmap.json", "project/feature_registry.json", "project/backlog.json",
                             "project/build_history.json", "project/java_product_plan.json")
IMAGE_BAKED_PROJECT_PREFIXES = ("project/archive/",)
# Paths that reach no runtime workload (PO 2026-12-05, fast delivery): tooling, documentation, project state and relay
# text, markdown anywhere, and test-only sources are not in any image the ship rolls out. The image-baked project files
# above and the UI mockups stay baked (checked first). An unknown non-test runtime path still deploys every target.
# deploy/hosta/ holds HOST-A host files (systemd units, nft, sysctl, the platform backup script), installed on the host by
# hand and in no image; D20261214-02 rolled 8 of 8 workloads for deploy/hosta/nexus-platform-backup.sh.
NO_RUNTIME_PREFIXES = ("tools/", "docs/", "project/", "relay/", "deploy/hosta/")
# Gradle test modules nothing depends on and no image contains (module independence phase 2, step 1, D6; D20261206-40 rolled
# 8 of 8 workloads for ui2/integration-tests/build.gradle.kts).
# ui2/test-support/ is no module but a source directory that only test source sets compile (D20261227-53 rolled 9 of 9 for
# it); TestSupportIsTestOnlyFenceTest (architecture-tests) fails when a build file starts to use it any other way.
NO_RUNTIME_TEST_MODULES = ("ui2/architecture-tests/", "ui2/integration-tests/", "ui2/test-support/")
# Setting files in no image (D20261225-08 rolled 8 of 8 for .gitattributes). Exact names only: run_build.sh tars ui2,
# project and docs as the build context and no rolled-out Containerfile copies these (requirements-dev.txt goes only into
# the test-runner image, which no ship rolls out). .dockerignore is not listed: it decides what enters the image.
# ui2/MODULE_MAP.yaml is read by the delivery tools, the tests and the frontend check only; its test scope stays "full".
NO_RUNTIME_FILES = (".gitattributes", ".gitignore", ".gitleaks.toml", "pytest.ini", "requirements-dev.txt",
                    "ui2/MODULE_MAP.yaml")
FASTPATH_MAX_FILES = 400
# A full-regression check runs longer than 15 min (PR 705, 2026-11-03); NEXUS_CHECKS_TIMEOUT_S overrides.
CHECKS_TIMEOUT_S = int(os.environ.get("NEXUS_CHECKS_TIMEOUT_S", str(45 * 60)))
CHECKS_POLL_S = 15
# Run after the merge instead of gating it (PO_DECISION_RECORD_2026_11_04_DEV_MODE_DELEGATIONS.md).
# CodeQL (a full Java build) and the lockfile scan also run on push to main and must not slow docs-only ships.
POST_MERGE_CHECKS = frozenset({"full-regression", "targeted-regression", "dependency-scan",
                               "Analyze (java-kotlin)", "Analyze (javascript-typescript)"})
# The parallel jobs of the nightly full regression ("nightly-vitest (2)"): they appear on a pull request head only after
# a manual dispatch and never gate a ship, like their verdict job full-regression.
NIGHTLY_CHECK_PREFIX = "nightly-"


def _is_post_merge_check(name) -> bool:
    return name in POST_MERGE_CHECKS or str(name or "").startswith(NIGHTLY_CHECK_PREFIX)
CHECKS_EMPTY_GRACE_S = 120
CHECKS_TRANSIENT_ERRORS = 4
FAILING_CONCLUSIONS = {"FAILURE", "CANCELLED", "TIMED_OUT", "ACTION_REQUIRED", "STARTUP_FAILURE", "STALE"}
PASSING_CONCLUSIONS = {"SUCCESS", "NEUTRAL", "SKIPPED"}


def is_docs_path(path: str) -> bool:
    """True when `path` (repository-relative, as git prints it) is documentation or state text only."""
    if not path or path.startswith("/") or "\\" in path or any(part in ("", ".", "..") for part in path.split("/")):
        return False
    if path.startswith(DOCS_EXCLUDED):
        return False
    if "/" not in path:
        return path.endswith(DOCS_ROOT_SUFFIXES)
    for prefix, extensions in DOCS_TREE_EXTENSIONS.items():
        if path.startswith(prefix):
            return path.lower().endswith(extensions)
    return False


def is_no_runtime_path(path: str) -> bool:
    """True when `path` is in no image the ship rolls out: tools/, docs/, project/, relay/, any *.md, or test-only
    sources (src/test/, frontend *.test.ts(x), tools/tests/), the two Gradle test modules architecture-tests and
    integration-tests (their build files too), the shared test sources ui2/test-support, and the exact NO_RUNTIME_FILES. Callers check the image-baked project files
    first."""
    if not path or path.startswith("/") or "\\" in path or any(part in ("", ".", "..") for part in path.split("/")):
        return False
    if path in NO_RUNTIME_FILES or path.startswith(NO_RUNTIME_PREFIXES + NO_RUNTIME_TEST_MODULES) \
            or path.lower().endswith(".md"):
        return True
    if path.startswith("ui2/") and ("/src/test/" in path
                                    or (path.startswith("ui2/frontend/") and path.endswith((".test.ts", ".test.tsx")))):
        return True
    return False


def classify_changed_paths(raw_diff_z: str) -> tuple[bool, list[str], list[str]]:
    """Classify `git diff --raw -z --no-renames` output: (docs_only, offending paths, all paths).

    Renames are split into delete+add by --no-renames, so both sides are checked. A symbolic link, a submodule or an
    executable file is never documentation, whatever its name: only regular 0644 files (or a deletion of one) pass."""
    fields = raw_diff_z.split("\0")
    if fields and fields[-1] == "":
        fields.pop()
    if len(fields) % 2 or not fields:
        return False, ["<unparseable diff>"], []
    paths, offenders = [], []
    for index in range(0, len(fields), 2):
        parts = fields[index].lstrip(":").split()
        path = fields[index + 1]
        paths.append(path)
        regular = len(parts) >= 5 and all(mode in ("100644", "000000") for mode in parts[:2])
        if not regular or not is_docs_path(path):
            offenders.append(path)
    if len(paths) > FASTPATH_MAX_FILES:
        offenders.append("<more than %d files>" % FASTPATH_MAX_FILES)
    return not offenders, offenders, paths


def _docs_only_change(branch: str) -> tuple[bool, list[str], list[str]]:
    raw = subprocess.run(["git", "diff", "--raw", "-z", "--no-renames", "origin/main", branch],
                         cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120)
    if raw.returncode != 0:
        return False, ["<git diff failed>"], []
    return classify_changed_paths(raw.stdout)


# --- Frontend fast path (PO 2026-11-11, built 2026-11-13) --------------------------------------------------------
# A one-line UI fix took 33 minutes through the full ship. The bundle is compiled into the service image
# (ui2/Containerfile stage 0), but only ui2-service is routed from the ingress (deploy/ui2/60-ingress.yaml), so a
# change confined to the frontend has no reason to roll out the worker, policy, configuration, compliance and
# packet-analysis modules (each followed by its own module e2e, about 100 s apiece), to build the Packet Analysis
# image, or to wait for a Java pretest. What it keeps: tsc and vitest (the pretest profile), the isolated preview e2e,
# GitHub's checks (which run the Java suites on the pull request), the rollback snapshot, the security gate on the
# service image and the production e2e.
# Closed list, like the docs one. Build configuration is NOT qualifying even though it sits under ui2/frontend:
# package.json / package-lock.json (dependencies reach the image and the security gate), vite.config.ts,
# tsconfig.json, index.html, public/, Dockerfile.e2e, playwright*.ts, .dockerignore, FIDELITY_NOTES.md.
FRONTEND_TREE_PREFIXES = ("ui2/frontend/src/", "ui2/frontend/tests/", "ui2/frontend/e2e/")
FRONTEND_EXTENSIONS = (".ts", ".tsx", ".mts", ".mjs", ".css", ".json", ".svg", ".png", ".jpg", ".jpeg", ".webp", ".woff2")
FRONTEND_FORBIDDEN_SEGMENTS = ("node_modules", "dist", ".git")
FRONTEND_DEPLOY_TARGETS = ("service",)
# The e2e runner's own sources. No workload image has them: ui2/Containerfile's build stages copy them (the build's tsc
# type-checks them) but its final stage takes only the jar and project/*.json. The runner image
# (ui2/frontend/Dockerfile.e2e) copies them. A change of only these rolls nothing (D20261228-10 and -06 restarted the
# service for them).
E2E_RUNNER_PREFIX = "ui2/frontend/e2e/"
# The runner image is built only inside a deploy (deploy/ui2-image-build/run_build.sh: context stream, service image,
# security gate, runner image). Naming packet-analysis while no engine image is built makes run_build.sh drop it, which
# leaves no target to roll out.
E2E_IMAGE_ONLY_TARGETS = ("packet-analysis",)
# Every rollout target, in hosta_deploy.sh's default order (= ui2/MODULE_MAP.yaml all_deploy_targets; a test pins both).
ALL_DEPLOY_TARGETS = ("service", "worker", "configuration", "compliance", "policy", "backup", "script-runner",
                      "change", "packet-analysis")
# The modules that keep their current image on a frontend ship; each must already run a commit whose difference to
# this branch is frontend/documentation only (see evaluate_deployed_modules).
OTHER_MODULES = ("worker", "configuration", "compliance", "policy", "packet-analysis")
BACKEND_PREFIXES = ("ui2/", "deploy/", "tools/", "scripts/", "utils/", "static/", "templates/", "config/", "bin/")
DEPLOYED_PROBE = r"""export KUBECONFIG=$HOME/.kube/config
for d in worker configuration compliance policy packet-analysis; do
  img=$(kubectl -n ui2 get deploy ui2-$d -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null)
  pod=$(kubectl -n ui2 get pods -l app.kubernetes.io/component=$d --field-selector=status.phase=Running -o name 2>/dev/null | head -1)
  c=
  [ -n "$pod" ] && c=$(kubectl -n ui2 exec "$pod" -- cat /app/project/deploy_info.json 2>/dev/null | tr -d ' \n' | sed -n 's/.*"commit":"\([0-9a-f]\{40\}\)".*/\1/p')
  i=${img##*@}
  echo "$d ${i:--} ${c:--}"
done
"""


def is_frontend_path(path: str) -> bool:
    """True when `path` is frontend source, unit test or e2e spec text under ui2/frontend (never build configuration)."""
    if not path or path.startswith("/") or "\\" in path or any(part in ("", ".", "..") for part in path.split("/")):
        return False
    if any(part in FRONTEND_FORBIDDEN_SEGMENTS for part in path.split("/")):
        return False
    return path.startswith(FRONTEND_TREE_PREFIXES) and path.lower().endswith(FRONTEND_EXTENSIONS)


def _diff_entries(raw_diff_z: str) -> list[tuple[bool, str]] | None:
    """(regular 0644 file or deletion, path) per record of `git diff --raw -z --no-renames`; None if unparseable."""
    fields = raw_diff_z.split("\0")
    if fields and fields[-1] == "":
        fields.pop()
    if len(fields) % 2 or not fields:
        return None
    entries = []
    for index in range(0, len(fields), 2):
        parts = fields[index].lstrip(":").split()
        entries.append((len(parts) >= 5 and all(mode in ("100644", "000000") for mode in parts[:2]), fields[index + 1]))
    return entries


def _offender_class(regular: bool, path: str) -> str:
    if not regular:
        return "irregular_file"
    if path.startswith("ui2/frontend/"):
        return "frontend_build_config"
    if path.startswith(BACKEND_PREFIXES) or path.startswith(".github/workflows/"):
        return "backend"
    return "other"


def classify_change(raw_diff_z: str) -> dict:
    """Classify `git diff --raw -z --no-renames` output into the ship path it qualifies for.

    kind: 'docs_only' (every path documentation), 'frontend' (every path frontend source/tests/e2e or documentation,
    at least one frontend), or 'full' (anything else, an unparseable diff, or too many files). `offenders` lists the
    paths that forced 'full', `classes` counts them by why (backend, frontend_build_config, irregular_file, other)."""
    entries = _diff_entries(raw_diff_z)
    if entries is None:
        return {"kind": "full", "why": "no changed paths" if raw_diff_z == "" else "the diff could not be parsed", "offenders": ["<unparseable diff>"],
                "classes": {"other": 1}, "paths": [], "frontend_files": 0}
    docs = frontend = 0
    offenders, classes = [], {}
    for regular, path in entries:
        if regular and is_docs_path(path):
            docs += 1
        elif regular and is_frontend_path(path):
            frontend += 1
        else:
            offenders.append(path)
            cls = _offender_class(regular, path)
            classes[cls] = classes.get(cls, 0) + 1
    paths = [path for _, path in entries]
    if len(paths) > FASTPATH_MAX_FILES:
        offenders.append("<more than %d files>" % FASTPATH_MAX_FILES)
        classes["other"] = classes.get("other", 0) + 1
    if offenders:
        first = offenders[0]
        worst = sorted(classes, key=lambda c: ("backend", "frontend_build_config", "irregular_file", "other").index(c))[0]
        return {"kind": "full", "why": "%s change: %s" % (worst.replace("_", " "), first), "offenders": offenders,
                "classes": classes, "paths": paths, "frontend_files": frontend}
    if frontend == 0:
        return {"kind": "docs_only", "why": "every changed path is documentation", "offenders": [], "classes": {},
                "paths": paths, "frontend_files": 0}
    return {"kind": "frontend", "offenders": [], "classes": {}, "paths": paths, "frontend_files": frontend,
            "why": "every changed path is frontend source/tests/e2e under ui2/frontend or documentation "
                   "(%d frontend file%s)" % (frontend, "" if frontend == 1 else "s")}


def _change_verdict(branch: str, base: str = "origin/main", merge_base: bool = False) -> dict:
    """classify_change of the branch against `base`; any git failure is a 'full' verdict (fail closed)."""
    spec = [base + "..." + branch] if merge_base else [base, branch]
    raw = subprocess.run(["git", "diff", "--raw", "-z", "--no-renames", *spec],
                         cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120)
    if raw.returncode != 0:
        return classify_change("")
    return classify_change(raw.stdout)


def evaluate_deployed_modules(listing: str, classify_since) -> tuple[bool, str]:
    """Decide from the host probe whether every module that stays on its image is current enough.

    `listing` has one line per module: '<module> <image digest or -> <deployed commit or ->'. A module whose pod is not
    running (policy can be scaled to zero) borrows the commit of another module with the same digest. `classify_since(c)`
    returns classify_change of the diff from commit `c` to the branch, or None when git cannot compute it. True only if
    every module resolves to a commit and every such diff is documentation/frontend only: a main that carries backend
    changes the other modules never received (e.g. an earlier merge whose deploy failed) must take the full path, or the
    new service would run ahead of them."""
    rows = {}
    for line in listing.splitlines():
        match = re.fullmatch(r"(\S+) (sha256:[0-9a-f]{64}|-) ([0-9a-f]{40}|-)", line.strip())
        if match and match.group(1) in OTHER_MODULES:
            rows[match.group(1)] = (match.group(2), match.group(3))
    unreadable = [m for m in OTHER_MODULES if m not in rows or rows[m][0] == "-"]
    if unreadable:
        return False, "module image unreadable: " + ", ".join(unreadable)
    by_digest: dict[str, str] = {}
    for digest, commit in rows.values():
        if commit != "-" and by_digest.setdefault(digest, commit) != commit:
            return False, "one image digest reports two commits"
    commits = set()
    for module in OTHER_MODULES:
        commit = by_digest.get(rows[module][0])
        if commit is None:
            return False, module + ": deployed commit unknown"
        commits.add(commit)
    for commit in sorted(commits):
        verdict = classify_since(commit)
        if verdict is None:
            return False, "deployed commit " + commit[:12] + " is not in the local history"
        if verdict["kind"] not in ("frontend", "docs_only"):
            return False, "deployed commit %s differs from this branch beyond frontend/docs: %s" % (commit[:12], verdict["why"])
    return True, "%d other modules run %d commit(s) that differ from this branch in frontend/docs paths only" % (
        len(OTHER_MODULES), len(commits))


def _host() -> str | None:
    host = os.environ.get("NEXUS_HOST", "").strip()
    if host:
        return host
    try:
        return (Path.home() / ".config" / "nexus" / "hosta").read_text().splitlines()[0].strip() or None
    except (OSError, IndexError):
        return None


# The tree update ~/run_build.sh does (fetch, checkout main, pull) as the tree owner, without any build or rollout.
HOST_TREE_REFRESH = r"""set -eu
REPO=/opt/nexus
OWNER=nexus
as_tree_owner() { if [ "$(id -un)" = "$OWNER" ]; then (umask 0022 && "$@"); else (umask 0022 && sudo -n -u "$OWNER" "$@"); fi; }
cd "$REPO"
as_tree_owner git fetch -q
as_tree_owner git checkout -q main
as_tree_owner git pull -q --ff-only origin main
git -c safe.directory="$REPO" -C "$REPO" rev-parse HEAD
"""


def _refresh_host_tree(commit: str) -> bool:
    """Bring HOST-A's deploy tree (/opt/nexus) to `commit` without building or rolling anything.

    A change with no runtime path skips the deploy, but the host runs scripts from that tree (e2e, crontab tools), so it
    must still reach the merged commit. True only when the tree's HEAD equals `commit`; any failure is False and the
    caller deploys instead (never toward a stale tree)."""
    host = _host()
    if host is None or not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        return False
    try:
        probe = subprocess.run(["ssh", *hosta_ssh.HOSTA_SSH_OPTIONS, "-o", "BatchMode=yes", host, "bash", "-s"],
                               input=HOST_TREE_REFRESH, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError):
        return False
    lines = probe.stdout.split() if probe.returncode == 0 else []
    return bool(lines) and lines[-1] == commit


# A read of the deploy tree's uncommitted tracked changes (--no-optional-locks: not even the index is written). The
# pipeline never cleans, stashes or overwrites that tree: a person does.
HOST_TREE_STATUS = r"""set -eu
echo HOST_TREE_BEGIN
git --no-optional-locks -c safe.directory=/opt/nexus -C /opt/nexus status --porcelain -z --untracked-files=no --no-renames
"""


def _host_tree_dirty() -> set[str] | None:
    """Tracked paths with uncommitted changes in HOST-A's deploy tree; None when it could not be read."""
    host = _host()
    if host is None:
        return None
    try:
        probe = subprocess.run(["ssh", *hosta_ssh.HOSTA_SSH_OPTIONS, "-o", "BatchMode=yes", host, "bash", "-s"],
                               input=HOST_TREE_STATUS, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None
    _, found, listing = probe.stdout.partition("HOST_TREE_BEGIN\n")
    if probe.returncode != 0 or not found:
        return None
    return {entry[3:] for entry in listing.split("\0") if len(entry) > 3}    # "XY path"


def _stop_on_dirty_host_tree(branch: str) -> None:
    """Stop before anything is pushed or merged when the host's pull would refuse this change (2026-12-25, D20261225-17).
    An unreadable tree does not stop the ship."""
    dirty = _host_tree_dirty()
    if not dirty:
        return
    changed = _git("diff", "--name-only", "--no-renames", "-z", "origin/main..." + branch).split("\0")
    hit = sorted(dirty.intersection(changed))
    if not hit:
        return
    more = " +%d more" % (len(hit) - 3) if len(hit) > 3 else ""
    raise SystemExit("HOST_TREE_DIRTY %s%s: uncommitted changes in the host checkout; nothing pushed or merged"
                     % (" ".join(hit[:3]), more))


def _deployed_state_check(branch: str) -> tuple[bool, str]:
    """Read-only probe of HOST-A (kubectl get/exec of /app/project/deploy_info.json), then evaluate_deployed_modules."""
    host = _host()
    if host is None:
        return False, "no host configured (NEXUS_HOST or ~/.config/nexus/hosta)"
    try:
        probe = subprocess.run(["ssh", *hosta_ssh.HOSTA_SSH_OPTIONS, "-o", "BatchMode=yes", host, "bash", "-s"],
                               input=DEPLOYED_PROBE, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return False, "host probe unavailable"
    if probe.returncode != 0:
        return False, "host probe failed"

    def classify_since(commit: str) -> dict | None:
        raw = subprocess.run(["git", "diff", "--raw", "-z", "--no-renames", commit, branch],
                             cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120)
        if raw.returncode != 0:
            return None
        if raw.stdout == "":
            # The module already runs exactly this tree (found live on 2026-11-13: an empty diff is not "unparseable").
            return {"kind": "docs_only", "why": "no change", "offenders": [], "classes": {}, "paths": [],
                    "frontend_files": 0}
        return classify_change(raw.stdout)

    return evaluate_deployed_modules(probe.stdout, classify_since)


# --- Diff-driven deploy targets (Fable module-independence review 2026-12-02, step 1) --------------------------------
# The probe reads, per workload, its image digest and the commit its running pod was built from (deploy_info.json), and
# the general-fallback flags of module_runtime_control (module name and a boolean only). Read-only: get and exec of cat
# and of one SELECT; nothing is applied, scaled or set.
MODULE_STATE_PROBE = r"""export KUBECONFIG=$HOME/.kube/config
for d in service worker configuration compliance policy backup script-runner change packet-analysis; do
  img=$(kubectl -n ui2 get deploy ui2-$d -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null)
  [ -z "$img" ] && have=$(kubectl -n ui2 get deploy ui2-$d --ignore-not-found -o name 2>/dev/null) && [ -z "$have" ] && echo "absent $d"
  pod=$(kubectl -n ui2 get pods -l app.kubernetes.io/component=$d --field-selector=status.phase=Running -o name 2>/dev/null | head -1)
  c=
  [ -n "$pod" ] && c=$(kubectl -n ui2 exec "$pod" -- cat /app/project/deploy_info.json 2>/dev/null | tr -d ' \n' | sed -n 's/.*"commit":"\([0-9a-f]\{40\}\)".*/\1/p')
  i=${img##*@}
  echo "$d ${i:--} ${c:--}"
done
kubectl -n ui2 exec ui2-db-0 -- sh -c 'psql -U "${POSTGRES_USER:-$POSTGRESQL_USER}" -d ui2 -Atc "select module, fallback_enabled from module_runtime_control"' 2>/dev/null \
  | sed -n 's/^\([a-z_]*\)|\([tf]\)$/fallback \1 \2/p'
"""


def _module_map():
    return pretest_scope.load_module_map(REPO_ROOT)


def deploy_plan(paths: list[str], module_map=None) -> dict:
    """The workloads a change reaches, from ui2/MODULE_MAP.yaml alone (no host state).

    {"all": bool, "targets": tuple in all_deploy_targets order (may be empty: documentation and test sources reach no
    workload), "modules": [...], "why": str, "no_runtime": bool}. "all" (every target) for an unmapped or shared path,
    an unusual path, no paths, or an unreadable map: fail closed. "no_runtime" is True when every path reaches no
    runtime workload (is_no_runtime_path; the image-baked project files do reach the service), so nothing is deployed.
    "e2e_only" (only present when True): the change has e2e runner sources and nothing else in it reaches a workload, so
    only the runner image is built. It reads paths alone; the ship drops it for a link (classify_change)."""
    def everything(why):
        return {"all": True, "targets": tuple(getattr(module_map, "all_targets", ())), "modules": [], "why": why}
    if module_map is None:
        try:
            module_map = _module_map()
        except ValueError as error:
            return everything("module map unreadable: " + str(error)[:160])
    if not paths:
        return everything("no changed paths")
    targets, modules, runtime = set(), set(), 0
    runner_sources, other_sources = False, False
    for path in paths:
        if not path or path.startswith("/") or "\\" in path or any(part in ("", ".", "..") for part in path.split("/")):
            return everything("unusual path: " + path[:80])
        runner = path.startswith(E2E_RUNNER_PREFIX) and is_frontend_path(path)
        runner_sources = runner_sources or runner
        if path in IMAGE_BAKED_PROJECT_FILES or path.startswith(IMAGE_BAKED_PROJECT_PREFIXES) \
                or path.startswith("docs/design/ui2_mockups/"):
            targets |= set(module_map.ui_targets)        # baked into the image the service serves
            runtime += 1
            continue
        if is_docs_path(path) or is_no_runtime_path(path):
            continue
        runtime += 1
        rule = module_map.rule_for(path)
        if rule is None:
            return everything("path outside the module map: " + path[:120])
        if rule.shared:
            return everything("shared path (module %s): %s" % (rule.module, path[:120]))
        modules.add(rule.module)
        targets |= module_map.deploy_targets_of(path, rule)
        # Under e2e/ only a runner source counts; an unknown kind of file there rolls as before.
        other_sources = other_sources or not (
            runner or (pretest_scope.is_test_only(path) and not path.startswith(E2E_RUNNER_PREFIX)))
    ordered = module_map.ordered(targets)
    plan = {"all": False, "targets": ordered, "modules": sorted(modules), "no_runtime": runtime == 0,
            "why": "modules %s reach %s" % (",".join(sorted(modules)) or "-", ",".join(ordered) or "no workload")}
    if runner_sources and not ordered and not other_sources:
        plan["e2e_only"] = True
    return plan


def parse_module_state(listing: str) -> tuple[dict, dict]:
    """MODULE_STATE_PROBE output -> ({workload: (digest or '-', commit or '-')}, {module: fallback_enabled})."""
    rows, fallback = {}, {}
    for line in listing.splitlines():
        line = line.strip()
        match = re.fullmatch(r"([a-z-]+) (sha256:[0-9a-f]{64}|-) ([0-9a-f]{40}|-)", line)
        if match:
            rows[match.group(1)] = (match.group(2), match.group(3))
            continue
        match = re.fullmatch(r"fallback ([a-z_]+) ([tf])", line)
        if match:
            fallback[match.group(1)] = match.group(2) == "t"
    return rows, fallback


def absent_workloads(listing: str) -> set:
    """Workloads the probe saw with no Deployment in namespace ui2 ("absent <workload>" lines: kubectl answered, the
    Deployment is not there). An unreadable workload (kubectl failed) is never listed as absent."""
    return {m.group(1) for line in listing.splitlines() if (m := re.fullmatch(r"absent ([a-z-]+)", line.strip()))}


def settle_targets(base: tuple, listing: str, plan_since, module_map) -> tuple[tuple | None, list[str]]:
    """Add to `base` every workload the running fleet needs beyond this change; (None, [why]) means deploy everything.

    A workload outside `base` is added when its image or deployed commit is unreadable, or when deploy_plan of the diff
    from its deployed commit to the shipped commit reaches it (or is "all"): main carries a change it never received.
    A policy/backup target adds the general worker unless the host reads fallback_enabled=false for it (module_deploy.py
    skips a target still on the general fallback; the general worker runs its jobs). `plan_since(commit)` returns that
    deploy_plan or None when git cannot compute it."""
    rows, fallback = parse_module_state(listing)
    absent = absent_workloads(listing)
    by_digest: dict[str, str] = {}
    for digest, commit in rows.values():
        if digest != "-" and commit != "-" and by_digest.setdefault(digest, commit) != commit:
            return None, ["one image digest reports two commits"]
    targets, notes, plans = set(base), [], {}
    for workload in module_map.all_targets:
        if workload in targets:
            continue
        digest, commit = rows.get(workload, ("-", "-"))
        if digest == "-" and workload in absent:
            # PO 2026-12-05: a workload with no Deployment (script-runner without its broker secrets) is not "unreadable";
            # the plan does not reach it, so it is left out; select_deploy_targets logs the skip.
            continue
        if digest == "-":
            targets.add(workload)
            notes.append(workload + ": image unreadable")
            continue
        commit = commit if commit != "-" else by_digest.get(digest)
        if commit is None:
            targets.add(workload)
            notes.append(workload + ": deployed commit unknown")
            continue
        if commit not in plans:
            plans[commit] = plan_since(commit)
        since = plans[commit]
        if since is None:
            targets.add(workload)
            notes.append(workload + ": deployed commit " + commit[:12] + " not in the local history")
        elif since["all"] or workload in since["targets"]:
            targets.add(workload)
            notes.append("%s: behind since %s (%s)" % (workload, commit[:12], since["why"][:80]))
    for module in module_map.fallback_targets:
        role = module.replace("-", "_")
        if module in targets and "worker" not in targets and fallback.get(role) is not False:
            targets.add("worker")
            notes.append("%s: %s, so the general worker is rolled too" % (
                module, "on the general fallback" if fallback.get(role) else "fallback state unreadable"))
    return module_map.ordered(targets), notes


def _module_state() -> tuple[str | None, str]:
    """Run MODULE_STATE_PROBE on the host; (listing, '') or (None, why)."""
    host = _host()
    if host is None:
        return None, "no host configured (NEXUS_HOST or ~/.config/nexus/hosta)"
    try:
        probe = subprocess.run(["ssh", *hosta_ssh.HOSTA_SSH_OPTIONS, "-o", "BatchMode=yes", host, "bash", "-s"],
                               input=MODULE_STATE_PROBE, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None, "host probe failed"
    if probe.returncode != 0:
        return None, "host probe failed (exit %d)" % probe.returncode
    return probe.stdout, ""


def _plan_since(commit: str, target: str):
    try:
        raw = subprocess.run(["git", "diff", "--raw", "-z", "--no-renames", commit, target],
                             cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120)
    except (subprocess.SubprocessError, OSError):  # a slow or failed diff after the merge deploys everything
        return None
    if raw.returncode != 0:
        return None
    if raw.stdout == "":
        return {"all": False, "targets": (), "modules": [], "why": "no change"}
    entries = _diff_entries(raw.stdout)
    return None if entries is None else deploy_plan([path for _, path in entries])


def failed_e2e_specs(output: str, limit: int = 40) -> list[str]:
    """Spec file:line of every failed test in an e2e output ("✘ ... › e2e/x.spec.ts:57:3 › title" headers), sorted, once
    each. Only the location is kept; a title or an error line never leaves the output."""
    found = set()
    for line in output.splitlines():
        if line.lstrip()[:1] in ("✘", "✗", "×"):
            match = re.search(r"(?:^|[\s/])([A-Za-z0-9_.-]+\.spec\.ts):(\d+)", line)
            if match:
                found.add("%s:%s" % match.groups())
    return sorted(found)[:limit]


def select_deploy_targets(plan: dict, commit: str) -> dict:
    """The rollout of one ship: {"all": bool, "targets": tuple, "why": str}. Every target when the plan says so or the
    fleet's state cannot be read; otherwise the plan, plus what settle_targets adds; the service alone when nothing
    in the change reaches a workload (test sources only). An e2e-runner-only change rolls nothing ("e2e_image")."""
    try:
        module_map = _module_map()
    except ValueError as error:
        return {"all": True, "targets": (), "why": "module map unreadable: " + str(error)[:160]}
    everything = {"all": True, "targets": module_map.all_targets}
    if plan["all"]:
        return dict(everything, why=plan["why"])
    if plan.get("e2e_only"):
        # As for no runtime path below: no probe, no rollout; only the runner image is new.
        return {"all": False, "targets": (), "e2e_image": True,
                "why": "e2e runner sources only: the runner image is built, no workload is rolled"}
    if plan.get("no_runtime"):
        # PO 2026-12-05: nothing in the change is in an image, so no module is rolled (and the host is not probed);
        # a workload that is behind from an earlier ship is caught up by the next runtime deploy (settle_targets).
        return {"all": False, "targets": (), "none": True, "why": "no runtime path"}
    listing, problem = _module_state()
    if listing is None:
        return dict(everything, why="deployed module state unreadable: " + problem)
    targets, notes = settle_targets(plan["targets"], listing, lambda since: _plan_since(since, commit), module_map)
    if targets is None:
        return dict(everything, why="; ".join(notes))
    for workload in module_map.all_targets:
        if workload in absent_workloads(listing) and workload not in targets:
            print("DEPLOY: skip %s (no live deployment)" % workload, flush=True)
    why = plan["why"] + ("; " + "; ".join(notes) if notes else "")
    if not targets:
        targets, why = tuple(module_map.ui_targets), why + "; no workload reached: the service is rolled"
    if set(targets) == set(module_map.all_targets):
        return dict(everything, why=why)
    return {"all": False, "targets": targets, "why": why}


def _log_deploy_targets(targets: tuple, total: int, why: str) -> None:
    """One parseable line per deploy (ship-runner.sh copies it to its log; daily-metrics.py counts workloads rolled)."""
    print("DEPLOY_TARGETS %d/%d %s | %s" % (len(targets), total, ",".join(targets), why[:300]), flush=True)
    print(json.dumps({"deploy_targets": list(targets), "workloads": len(targets), "of": total, "why": why[:300]}),
          flush=True)


def cmd_classify(args: argparse.Namespace) -> int:
    """Print the ship path a branch would take (for the pretest wrapper); read-only."""
    verdict = _change_verdict(args.branch, merge_base=not args.two_dot)
    path, why = verdict["kind"], verdict["why"]
    if path == "frontend" and args.check_deployed:
        current, detail = _deployed_state_check(args.branch)
        if not current:
            path, why = "full", "frontend-only change, but the other modules are not provably current: " + detail
    plan = deploy_plan(verdict["paths"]) if path != "docs_only" else {"all": False, "targets": ()}
    print(json.dumps({"path": path, "why": why, "first_paths": verdict["offenders"][:3],
                      "deploy_targets": "all" if plan["all"] else list(plan["targets"])}))
    return 0


def _gitleaks_added_content(branch: str) -> str:
    """Secret scan of what the branch adds, with the repository's own gitleaks configuration.

    Returns 'pass', 'unavailable' (binary not installed here) or raises SystemExit on a finding or a scanner error.
    The privacy gate (credential-shaped literals, identities) has already passed; this is the same scanner the
    production security gate runs at deploy, so a docs-only merge cannot carry a finding that blocks the next deploy."""
    if shutil.which("gitleaks") is None:
        return "unavailable"
    result = subprocess.run(["gitleaks", "git", "--redact=100", "--no-banner", "--config", ".gitleaks.toml",
                             "--log-opts=origin/main.." + branch, "."],
                            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=600)
    if result.returncode != 0:
        raise SystemExit("gitleaks reported a finding or failed on the docs-only branch; nothing pushed "
                         "(run it locally to see the location)")
    return "pass"


def _check_verdict(rollup: list[dict]) -> tuple[str, list[str], list[str]]:
    """Reduce a statusCheckRollup to ('pass'|'fail'|'pending'|'none', failed names, pending names).

    Skipped and neutral checks do not count as passing evidence and do not block; at least one check must have
    succeeded. Anything unrecognised is treated as pending, never as success."""
    failed, pending, succeeded = [], [], 0
    for item in rollup:
        name = str(item.get("name") or item.get("context") or "unnamed")
        if "state" in item and "status" not in item:                    # StatusContext
            state = str(item.get("state") or "").upper()
            if state == "SUCCESS":
                succeeded += 1
            elif state in ("FAILURE", "ERROR"):
                failed.append(name)
            else:
                pending.append(name)
            continue
        status = str(item.get("status") or "").upper()                    # CheckRun
        conclusion = str(item.get("conclusion") or "").upper()
        if status != "COMPLETED":
            pending.append(name)
        elif conclusion in FAILING_CONCLUSIONS:
            failed.append(name)
        elif conclusion == "SUCCESS":
            succeeded += 1
        elif conclusion not in PASSING_CONCLUSIONS:
            pending.append(name)
    if failed:
        return "fail", failed, pending
    if pending:
        return "pending", failed, pending
    return ("pass" if succeeded else "none"), failed, pending


def _push_empty_with_retry(args: list[str], waits: tuple[float, ...] = (3, 6, 12), sleep=None) -> None:
    """`git <args>`; a failed push is retried after each wait, and the last failure stops the ship."""
    sleep = sleep or time.sleep
    for wait in (*waits, None):
        try:
            _git(*args)
            return
        except SystemExit:
            if wait is None:
                raise
            sleep(wait)


def _gh_json(args: list[str]):
    """`gh ... --json` parsed, or None when gh failed or answered garbage (a re-run is best effort, never a verdict)."""
    try:
        r = subprocess.run(["gh", *args], cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout or "null")
    except ValueError:
        return None


def _rerun_missing_checks(url: str, sleep=None) -> bool:
    """A check that never appeared: close and reopen the pull request, which fires GitHub's `reopened` trigger again.
    Best effort; returns True only when both calls were accepted (a failed close skips the reopen)."""
    sleep = sleep or time.sleep
    try:
        closed = subprocess.run(["gh", "pr", "close", url], cwd=str(REPO_ROOT), capture_output=True, text=True,
                                timeout=120)
        if closed.returncode != 0:
            return False
        sleep(5)                                # let GitHub register the close before the reopen
        reopened = subprocess.run(["gh", "pr", "reopen", url], cwd=str(REPO_ROOT), capture_output=True, text=True,
                                  timeout=120)
    except (OSError, subprocess.SubprocessError):
        return False
    return reopened.returncode == 0


# Set by `_ship` right before `_wait_for_checks`: pushes one empty commit when close+reopen did not bring the checks.
_MISSING_CHECK_PUSH = None


def _codeql_summary_satisfied(rollup: list) -> bool:
    """True when a not-yet-passing `CodeQL` summary check can be ignored: at least one `Analyze (` check exists and
    every one of them completed with a passing conclusion, at least one of them SUCCESS."""
    items = [c for c in rollup if isinstance(c, dict)]
    summary = [c for c in items if c.get("name") == "CodeQL"]
    if not summary:
        return False
    if all(str(c.get("status") or "").upper() == "COMPLETED"
           and str(c.get("conclusion") or "").upper() in PASSING_CONCLUSIONS for c in summary):
        return False                            # already passing: nothing to override
    analyze = [c for c in items if str(c.get("name") or "").startswith("Analyze (")]
    if not analyze:
        return False
    conclusions = []
    for c in analyze:
        if str(c.get("status") or "").upper() != "COMPLETED":
            return False
        conclusion = str(c.get("conclusion") or "").upper()
        if conclusion not in PASSING_CONCLUSIONS:
            return False
        conclusions.append(conclusion)
    return "SUCCESS" in conclusions


def _rerun_pending_checks(url: str, pending: list[str] | tuple[str, ...] = (), sleep=None) -> int:
    """Checks stuck pending: cancel each unfinished workflow run of the pull request's head commit and run it again.
    Best effort; returns how many runs were re-run. `pending` only names them for the log."""
    sleep = sleep or time.sleep
    view = _gh_json(["pr", "view", url, "--json", "headRefName,headRefOid"])
    if not isinstance(view, dict) or not view.get("headRefName") or not view.get("headRefOid"):
        return 0
    runs = _gh_json(["run", "list", "--branch", str(view["headRefName"]), "--limit", "30",
                     "--json", "databaseId,status,headSha"])
    rerun = 0
    for run in runs if isinstance(runs, list) else []:
        if not isinstance(run, dict) or run.get("headSha") != view["headRefOid"] or run.get("status") == "completed":
            continue
        run_id = str(run.get("databaseId"))
        subprocess.run(["gh", "run", "cancel", run_id], cwd=str(REPO_ROOT), capture_output=True, text=True)
        for _ in range(6):                      # a cancelled run can be re-run only once it has completed
            sleep(10)
            again = subprocess.run(["gh", "run", "rerun", run_id], cwd=str(REPO_ROOT), capture_output=True, text=True)
            if again.returncode == 0:
                rerun += 1
                break
    return rerun


def _pr_checks_advisory() -> bool:
    """NEXUS_PR_CHECKS_ADVISORY=1 (shipq3.sh setting pr_checks_advisory): the ship does not wait for GitHub's checks."""
    return os.environ.get("NEXUS_PR_CHECKS_ADVISORY", "0").strip() == "1"


def _wait_for_checks(url: str, timeout: float = CHECKS_TIMEOUT_S, poll: float = CHECKS_POLL_S,
                     empty_grace: float = CHECKS_EMPTY_GRACE_S, sleep=None, clock=None,
                     on_missing_push=None) -> None:
    """Block until every non-skipped GitHub check on the pull request has succeeded; stop the ship otherwise.

    Before this gate (2026-11-03) `gh pr merge` ran four seconds after the PR was opened and never waited for the
    `validate` job. Fails closed: a failing check, no check appearing within the grace period, a timeout, or a gh
    that keeps erroring all stop the ship with the pull request left open for a human to look at."""
    sleep = sleep or time.sleep
    clock = clock or time.monotonic
    started = window = clock()
    errors = 0
    last = None
    reran = False
    missing_stage = 0                           # 0 none yet, 1 close+reopen tried, 2 empty commit pushed
    codeql_noted = False
    on_missing_push = on_missing_push or _MISSING_CHECK_PUSH
    pending: list[str] = []
    while True:
        view = subprocess.run(["gh", "pr", "view", url, "--json", "statusCheckRollup", "-q", ".statusCheckRollup"],
                              cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120)
        rollup = None
        if view.returncode == 0:
            try:
                rollup = json.loads(view.stdout.strip() or "[]")
                if not isinstance(rollup, list):
                    rollup = None
            except ValueError:
                rollup = None
        if rollup is None:
            errors += 1
            if errors >= CHECKS_TRANSIENT_ERRORS:
                raise SystemExit("could not read the pull request checks (" + url + "); not merged")
        else:
            errors = 0
            # PO decision 2026-11-04 (fast merge): the merge waits for validate and the scope routing; the regression
            # suites keep running on the pull request after the merge and a red result is fixed forward.
            if os.environ.get("NEXUS_WAIT_FULL_REGRESSION") != "1":
                # 2026-12-02: the `CodeQL` summary check can stay queued after both `Analyze (` jobs passed.
                codeql_ok = _codeql_summary_satisfied(rollup)
                if codeql_ok:
                    rollup = [c for c in rollup if not (isinstance(c, dict) and c.get("name") == "CodeQL")]
                    if not codeql_noted:
                        codeql_noted = True
                        print(json.dumps({"checks": "codeql_summary_satisfied", "pr": url}), flush=True)
                rollup = [c for c in rollup if not (isinstance(c, dict) and _is_post_merge_check(c.get("name")))]
            verdict, failed, pending = _check_verdict(rollup)
            if verdict == "pass":
                print(json.dumps({"checks": "pass", "pr": url, "waited_s": round(clock() - started)}), flush=True)
                return
            if verdict == "fail":
                raise SystemExit("pull request checks failed (" + url + "): " + ", ".join(sorted(failed))[:300]
                                 + "; not merged")
            if verdict == "none" and rollup:
                raise SystemExit("every pull request check was skipped (" + url + "); not merged")
            if verdict == "none" and clock() - window >= empty_grace:
                if missing_stage == 0:
                    # 2026-11-24 review: a check that never shows up is re-run once before the ship fails.
                    missing_stage, reran, window, last = 1, True, clock(), None
                    print(json.dumps({"checks": "rerun", "why": "missing"}), flush=True)
                    reopened = _rerun_missing_checks(url, sleep)
                    if not reopened and on_missing_push is not None:
                        missing_stage = 2
                        print(json.dumps({"checks": "empty_commit", "why": "reopen_failed"}), flush=True)
                        on_missing_push()
                    sleep(poll)
                    continue
                if missing_stage == 1 and on_missing_push is not None:
                    # 2026-12-02: close+reopen did not fire the event either; one empty commit fires `synchronize`.
                    missing_stage, window, last = 2, clock(), None
                    print(json.dumps({"checks": "empty_commit", "why": "missing"}), flush=True)
                    on_missing_push()
                    sleep(poll)
                    continue
                raise SystemExit("no pull request check appeared within " + str(int(empty_grace))
                                 + " s (" + url + "); not merged")
            state = (verdict, tuple(sorted(pending)))
            if state != last:
                print(json.dumps({"checks": "waiting", "pending": sorted(pending)[:8]}), flush=True)
                last = state
        if clock() - window >= timeout:
            if not reran and rollup is not None:
                # A check still pending at the timeout is re-run once (cancel + run again) before the ship fails.
                reran, window, last = True, clock(), None
                print(json.dumps({"checks": "rerun", "why": "pending", "pending": sorted(pending)[:8]}), flush=True)
                _rerun_pending_checks(url, pending, sleep)
                sleep(poll * 2)
                continue
            raise SystemExit("pull request checks still pending after " + str(int(timeout)) + " s (" + url
                             + "); not merged")
        sleep(poll)


PRETEST_TIMEOUT_S = int(os.environ.get("NEXUS_PRETEST_TIMEOUT_S", str(30 * 60)))
PRETEST_POLL_S = 5


def _await_pretest(path: str, timeout: float = PRETEST_TIMEOUT_S, poll: float = PRETEST_POLL_S,
                   sleep=None, clock=None) -> None:
    """Block until the caller's unit-test run (started in parallel with this ship) wrote its verdict; stop otherwise.

    2026-11-17: the queue wrapper ran the full unit tests BEFORE the ship (8-10 min, strictly serial). With
    `--await-pretest FILE` it starts them in the background and the ship runs the isolated preview meanwhile; nothing
    merges until FILE holds a first line `PASS`. Fails closed: `FAIL...`, any other first line, a missing file or a
    timeout all stop the ship before the merge (the pull request is closed by the caller, as for a red preview)."""
    sleep = sleep or time.sleep
    clock = clock or time.monotonic
    started = clock()
    last = None
    while True:
        try:
            lines = Path(path).read_text(errors="replace").splitlines()
        except OSError:
            lines = []
        first = lines[0].strip() if lines else ""
        if first == "PASS":
            print(json.dumps({"pretest": "pass", "waited_s": round(clock() - started)}), flush=True)
            return
        if first:
            raise SystemExit("unit tests did not pass (" + first[:200] + "); not merged")
        if last is None:
            print(json.dumps({"pretest": "waiting"}), flush=True)
            last = "waiting"
        if clock() - started >= timeout:
            raise SystemExit("unit test verdict still missing after " + str(int(timeout)) + " s (" + path + "); not merged")
        sleep(poll)


# --- Security gate beside the preview (PO decision 2026-11-23) -----------------------------------------------------
# The deploy gate's own Job (same blocking rules and accepted-CVE handling, run with the HOST's installed scanner
# scripts) scans the batch commit while the preview runs; the merge waits for its verdict
# (tools/security/security_verdict.py) and is bound to the scanned commit (`gh pr merge --match-head-commit`). The deploy
# reuses the PASS only on an exact match of commit, tree, policy, gate day and every rolled-out digest; otherwise it
# scans again and logs why.
PREVIEW_TIMEOUT_S = 7200
SECURITY_VERDICT_TIMEOUT_S = int(os.environ.get("NEXUS_SECURITY_VERDICT_TIMEOUT_S", str(60 * 60)))
SECURITY_VERDICT_POLL_S = 10.0
# The pregate runs beside the whole preview and then scans the image: its own budget covers both.
SECURITY_PREGATE_TOTAL_S = PREVIEW_TIMEOUT_S + SECURITY_VERDICT_TIMEOUT_S + 600
SECURITY_PREGATE_WRAPPER = REPO_ROOT / "tools" / "security" / "hosta_security_pregate.sh"
_PREGATE_LINE = re.compile(r"PASS [0-9a-f]{40} [0-9a-f]{40}|FAIL|NOT_CONFIGURED|UNAVAILABLE")


def _security_pregate_line(stdout: str, returncode: int) -> str:
    """The one verdict line of hosta_security_pregate.sh; no line, two lines or a failed wrapper -> FAIL."""
    lines = [l.strip() for l in stdout.splitlines() if _PREGATE_LINE.fullmatch(l.strip())]
    if returncode != 0 or len(lines) != 1:
        return "FAIL (no verdict from the pre-merge security gate)"
    return lines[0]


def _compact_security_summary(summary: str) -> str:
    """One short JSON line for the ship log: passed, scan_errors, blocking and only the non-zero `new` counts per scanner
    and severity. The full gate summary is several KB of zero counts; cut at 600 characters it hid which scanner blocked
    (2026-12-01: two batches). Keys and spacing stay what ship-runner.sh greps (`"passed": false`, `"scan_errors": 0`,
    `"blocking": N`). A summary that is not the expected shape is printed as it is (first 2000 characters), never dropped."""
    try:
        data = json.loads(summary)
        new = {tool: {sev: row["new"] for sev, row in sorted(sevs.items()) if row.get("new")}
               for tool, sevs in sorted(data["counts"].items())}
        compact = {"passed": data["passed"], "scan_errors": data["scan_errors"], "blocking": data["blocking"],
                   "new": {tool: sevs for tool, sevs in new.items() if sevs}}
        return json.dumps(compact, separators=(", ", ": "))
    except (ValueError, TypeError, KeyError, AttributeError):
        return summary[:2000]


def _security_pregate_marker() -> Path:
    return STATE_DIR / "security-pregate-enabled"


def _security_pregate_required() -> bool:
    """True once the pre-gate is configured: NOT_CONFIGURED / UNAVAILABLE then stop the merge like a FAIL.

    Configured = NEXUS_SECURITY_PREGATE_REQUIRED=1, or this runner has seen a pre-merge PASS before (sticky marker). An
    unreadable marker counts as configured (fail-closed)."""
    if os.environ.get("NEXUS_SECURITY_PREGATE_REQUIRED") == "1":
        return True
    try:
        _security_pregate_marker().stat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _premerge_pregate_enabled() -> bool:
    """The pre-merge security pregate leaves the ship path (PO decision record 2026-12-02 decision (3)) only once semgrep
    and gitleaks run per lane in the harness: until lane 20261202-0547-G1599-D47-ops-harness-one-gate-list-and-class-checks
    ships that, it stays ON (review 2026-12-02). NEXUS_SECURITY_PREGATE_PREMERGE=0 turns it off (shipq3.sh exports the
    delivery setting security_pregate_premerge, default 1); the deploy gate never changes."""
    return os.environ.get("NEXUS_SECURITY_PREGATE_PREMERGE", "1").strip() != "0"


# Ship windows (PO decision record 2026-12-02 decision (2), superseding the 2026-10-16 merge/deploy holds): the merge never
# holds; only the production rollout waits for a slot of NEXUS_ROLLOUT_SLOT_MIN minutes at each job window start
# (NEXUS_SHIP_WINDOW_STARTS, "HH:MM" or "HH" separated by spaces or commas, zone NEXUS_SHIP_WINDOW_TZ). The rollout of
# the pods follows the deploy start by NEXUS_ROLLOUT_LEAD_MIN minutes (security gate and image build), so the deploy
# start is held while start - lead <= now < start + slot - lead. shipq3.sh exports these from the delivery settings.
# Nightly e2e hold (review 2026-12-02): the ui2-e2e CronJob (02:00 Europe/Istanbul) and a deploy's production e2e must not
# run at once (one of them loses its machine session). The rollout must not land inside NEXUS_NIGHTLY_E2E_HOLD
# ("HH:MM-HH:MM", several separated by commas; "off" or empty disables), so the deploy start is held while
# hold_begin - lead <= now < hold_end - lead. Same switch (NEXUS_SHIP_WINDOWS) and zone as the slots.
ROLLOUT_WINDOW_DEFAULTS = {"starts": "00:00 02:00 06:00 12:00 18:00", "tz": "Europe/Istanbul", "slot": 10, "lead": 7,
                           "nightly_e2e_hold": "01:55-02:20"}


def _hold_ranges(text: str) -> list:
    """"HH:MM-HH:MM[, ...]" -> [(begin minute, length minutes)]; a range over midnight wraps; bad tokens are ignored."""
    ranges = []
    for token in re.split(r"[\s,]+", (text or "").strip()):
        match = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)-([01]?\d|2[0-3]):([0-5]\d)", token)
        if match:
            begin = int(match.group(1)) * 60 + int(match.group(2))
            end = int(match.group(3)) * 60 + int(match.group(4))
            length = (end - begin) % 1440
            if 0 < length <= 180:
                ranges.append((begin, length))
    return sorted(set(ranges))


def _rollout_window_settings(env=None) -> dict:
    env = os.environ if env is None else env
    def minutes(key, default):
        try:
            value = int(str(env.get(key, "")).strip() or default)
        except ValueError:
            value = default
        return max(0, min(value, 120))
    starts = []
    for token in re.split(r"[\s,]+", str(env.get("NEXUS_SHIP_WINDOW_STARTS") or ROLLOUT_WINDOW_DEFAULTS["starts"]).strip()):
        match = re.fullmatch(r"([01]?\d|2[0-3])(?::([0-5]\d))?", token)
        if match:
            starts.append(int(match.group(1)) * 60 + int(match.group(2) or 0))
    # Enabled only when the caller says so (shipq3.sh exports NEXUS_SHIP_WINDOWS from the settings, default 1); a manual
    # ship outside the runner never held before and does not now.
    hold = env.get("NEXUS_NIGHTLY_E2E_HOLD")
    hold = ROLLOUT_WINDOW_DEFAULTS["nightly_e2e_hold"] if hold is None else str(hold)
    return {"enabled": str(env.get("NEXUS_SHIP_WINDOWS", "0")).strip() == "1", "starts": sorted(set(starts)),
            "tz": str(env.get("NEXUS_SHIP_WINDOW_TZ") or ROLLOUT_WINDOW_DEFAULTS["tz"]),
            "slot": minutes("NEXUS_ROLLOUT_SLOT_MIN", ROLLOUT_WINDOW_DEFAULTS["slot"]),
            "lead": minutes("NEXUS_ROLLOUT_LEAD_MIN", ROLLOUT_WINDOW_DEFAULTS["lead"]),
            "e2e_holds": [] if hold.strip().lower() == "off" else _hold_ranges(hold)}


def rollout_hold_seconds(now: dt.datetime, settings: dict) -> tuple[float, str]:
    """Seconds the deploy start must still wait at `now` (aware datetime), and the window it waits for ("" = none).
    Of several windows holding at once the one ending last counts; the wait loop re-checks, so chained windows add up."""
    holds = settings.get("e2e_holds", [])
    if not settings["enabled"] or ((not settings["starts"] or settings["slot"] <= 0) and not holds):
        return 0.0, ""
    try:
        from zoneinfo import ZoneInfo
        local = now.astimezone(ZoneInfo(settings["tz"]))
    except Exception:  # noqa: BLE001 -- an unknown zone falls back to the host's local time, never to no hold
        local = now.astimezone()
    minute_of_day = local.hour * 60 + local.minute + local.second / 60.0
    best = (0.0, "")
    windows = [(start, settings["slot"], "%02d:%02d" % divmod(start, 60)) for start in settings["starts"]
               if settings["slot"] > 0]
    windows += [(begin, length, "nightly-e2e %02d:%02d" % divmod(begin, 60)) for begin, length in holds]
    for start, length, label in windows:
        for day in (-1440, 0, 1440):   # a window just after midnight held from the evening before
            begin = start + day - settings["lead"]
            if begin <= minute_of_day < begin + length:
                wait = (begin + length - minute_of_day) * 60.0
                if wait > best[0]:
                    best = (wait, label)
    return best


def _rollout_slot_wait(now=None, sleep=time.sleep, env=None) -> float:
    """Hold the deploy start while the rollout would land in a job window's slot; returns the seconds waited."""
    settings = _rollout_window_settings(env)
    waited = 0.0
    while True:
        current = now() if now else dt.datetime.now(dt.timezone.utc)
        hold, window = rollout_hold_seconds(current, settings)
        if hold <= 0:
            break
        if waited == 0.0:
            print(json.dumps({"rollout_hold": window, "wait_s": round(hold), "slot_min": settings["slot"],
                              "lead_min": settings["lead"]}), flush=True)
        step = min(hold, 60.0)
        sleep(step)
        waited += step
        longest = max([settings["slot"]] + [length for _, length in settings.get("e2e_holds", [])])
        if waited > (settings["slot"] + longest + settings["lead"] + 2) * 60:   # bounded, whatever the clock does
            break
    if waited:
        print(f"TIMING rollout_slot_wait {waited:.0f}", flush=True)
    return waited


class _SecurityPregate:
    """One running pre-merge gate: a background thread owning the wrapper process (its own process group).

    `cancel()` stops bash, the bundle stream and ssh (the host side then deletes its Job). `close()` -- called on every
    way out of the ship's pre-merge phase (a failed preview or pretest, a missing verdict, SIGINT/SIGTERM/SIGHUP, a pass) --
    cancels, then JOINS the thread: a cancel that lands before the thread has attached its process is carried out by the
    thread itself as soon as it attaches, and once `close()` returns the thread can no longer write a verdict file."""

    CLOSE_TIMEOUT_S = 60.0

    def __init__(self, verdict_path: Path):
        import threading
        self.verdict_path = verdict_path
        self.proc = None
        self.cancelled = False
        self.finished = False
        self.closed = False
        self._lock = threading.Lock()
        self.thread = None

    def attach(self, proc) -> bool:
        with self._lock:
            self.proc = proc
            return not self.cancelled

    def mark_finished(self) -> None:
        with self._lock:
            self.finished = True

    @staticmethod
    def _group_alive(pgid: int) -> bool:
        try:
            os.killpg(pgid, 0)
            return True
        except (ProcessLookupError, PermissionError, OSError):
            return False

    def cancel(self, grace: float = 10.0) -> None:
        with self._lock:
            self.cancelled = True
            proc = self.proc
            finished = self.finished
        if proc is None or (finished and proc.poll() is not None):
            return
        if proc.poll() is not None and not self._group_alive(proc.pid):
            return
        for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 5.0)):
            leader_was_alive = proc.poll() is None
            try:
                os.killpg(proc.pid, sig)
            except (ProcessLookupError, PermissionError, OSError):
                return
            deadline = time.monotonic() + wait
            if proc.poll() is None:
                try:
                    proc.wait(timeout=max(0.0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    continue
            if leader_was_alive and self._group_alive(proc.pid):
                # A child forked by the leader in the race window between the first killpg and leader exit may have
                # missed the signal; now that the leader has exited and cannot fork again, re-signal the group once.
                try:
                    os.killpg(proc.pid, sig)
                except (ProcessLookupError, PermissionError, OSError):
                    break
            while self._group_alive(proc.pid):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(0.05, remaining))
            if not self._group_alive(proc.pid):
                break
        print("SECURITY PREGATE: cancelled", flush=True)

    def join(self, timeout=None) -> None:
        if self.thread is not None:
            self.thread.join(timeout)

    def close(self, timeout: float | None = None) -> None:
        self.cancel()
        self.join(self.CLOSE_TIMEOUT_S if timeout is None else timeout)
        with self._lock:
            self.closed = True
        if self.thread is not None and self.thread.is_alive():
            # Still running after the timeout: kill whatever it attached meanwhile; it can no longer write a verdict.
            self.cancel(grace=5.0)
            print("SECURITY PREGATE: runner thread did not stop in time", flush=True)

    def write_verdict(self, line: str) -> bool:
        """Write the verdict line unless the ship has already closed this run (the file may be deleted by then)."""
        with self._lock:
            if self.closed:
                return False
            _write_verdict_line(self.verdict_path, line)
            return True


def _write_verdict_line(verdict_path: Path, line: str) -> None:
    fd, staged = tempfile.mkstemp(dir=str(verdict_path.parent), prefix=verdict_path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(line + "\n")
        os.replace(staged, verdict_path)
    except BaseException:
        Path(staged).unlink(missing_ok=True)
        raise


def _prune_security_verdicts(directory: Path, keep_s: float = 2 * 86400) -> None:
    cutoff = time.time() - keep_s
    for path in directory.glob("security-verdict-*"):
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink()
        except OSError:
            continue


def _security_verdict_path(commit: str) -> Path:
    """A fresh file per run: an orphan of an earlier run can never write this run's verdict."""
    import uuid
    return STATE_DIR / ("security-verdict-" + commit + "-" + uuid.uuid4().hex[:12] + ".txt")


def _start_security_pregate(repo: Path, commit: str, tree: str, verdict_path: Path, popen=subprocess.Popen,
                            total_timeout: float | None = None) -> _SecurityPregate:
    """Start the pre-merge gate in a background thread; its verdict line lands in `verdict_path` when it ends.

    Every failure inside the thread -- the wrapper cannot start, times out, prints garbage, a decoding error -- still
    writes a FAIL line, so the merge never waits for a verdict that cannot come."""
    import threading
    verdict_path.parent.mkdir(parents=True, exist_ok=True)
    _prune_security_verdicts(verdict_path.parent)
    verdict_path.unlink(missing_ok=True)
    handle = _SecurityPregate(verdict_path)
    budget = SECURITY_PREGATE_TOTAL_S if total_timeout is None else total_timeout

    def work() -> None:
        started = time.monotonic()
        line = "FAIL (pre-merge security gate could not run)"
        try:
            proc = popen(["bash", str(SECURITY_PREGATE_WRAPPER), "--repo", str(repo), "--commit", commit, "--tree", tree],
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                         encoding="utf-8", errors="replace", start_new_session=True)
            if not handle.attach(proc):
                handle.cancel()
                line = "FAIL (pre-merge security gate cancelled)"
            else:
                try:
                    stdout, _ = proc.communicate(timeout=budget)
                except subprocess.TimeoutExpired:
                    handle.cancel()
                    stdout, line = "", "FAIL (pre-merge security gate timed out)"
                else:
                    handle.mark_finished()
                    if handle.cancelled:
                        line = "FAIL (pre-merge security gate cancelled)"
                    else:
                        line = _security_pregate_line(stdout or "", proc.returncode)
                for summary in (stdout or "").splitlines():
                    if summary.startswith('{"passed":'):
                        print("SECURITY PREGATE SUMMARY: " + _compact_security_summary(summary), flush=True)
        except Exception as error:  # noqa: BLE001 -- any failure is a FAIL verdict, never a silent thread death
            line = "FAIL (pre-merge security gate error: " + type(error).__name__ + ")"
        finally:
            try:
                handle.write_verdict(line)
            except Exception as error:  # noqa: BLE001 -- the waiter then fails closed on its timeout
                print("SECURITY PREGATE: verdict not written (" + type(error).__name__ + ")", flush=True)
            print(f"TIMING security_pregate {time.monotonic() - started:.0f}", flush=True)

    handle.thread = threading.Thread(target=work, name="security-pregate", daemon=True)
    handle.thread.start()
    return handle


def _await_security_verdict(verdict_path: Path, commit: str, tree: str, timeout: float = SECURITY_VERDICT_TIMEOUT_S,
                            poll: float = SECURITY_VERDICT_POLL_S, sleep=time.sleep, monotonic=time.monotonic) -> str:
    sys.path.insert(0, str(REPO_ROOT / "tools" / "security"))
    from security_verdict import await_ship_verdict
    started = monotonic()
    required = _security_pregate_required()
    try:
        verdict = await_ship_verdict(verdict_path, commit, tree, timeout, poll, sleep, monotonic, required=required)
    finally:
        print(f"TIMING security_verdict_wait {monotonic() - started:.0f}", flush=True)
    if verdict == "PASS":
        try:
            marker = _security_pregate_marker()
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.touch()
        except OSError:
            pass
    print(json.dumps({"security_pregate": verdict, "required": required}), flush=True)
    return verdict


class _ShipTerminated(SystemExit):
    """Signal-induced ship termination: unwinds straight through pre-gate cleanup without running PR-close handlers."""


def _raise_on_terminate(signum, frame):
    raise _ShipTerminated("ship terminated by signal " + str(signum))


# The signals that end a ship and must unwind it through the pre-gate cleanup: a terminal hang-up (SIGHUP) is a
# termination like SIGTERM. The pre-gate runs in its own session (start_new_session), so a signal to the ship's process
# group never reaches it; only the ship's cleanup stops it, its ssh session, the repo ref and the HOST-A Job.
TERMINATING_SIGNALS = (signal.SIGTERM, signal.SIGHUP)


def _install_terminate_handlers() -> dict:
    """Make every terminating signal raise SystemExit so `finally` blocks run; returns the previous dispositions for
    `_close_security_pregate` to restore. Outside the main thread the caller owns signal handling: nothing is changed."""
    previous = {}
    for signum in TERMINATING_SIGNALS:
        try:
            previous[signum] = signal.signal(signum, _raise_on_terminate)
        except ValueError:  # not the main thread
            break
    return previous


def _close_security_pregate(pregate, pregate_path: Path, previous_ship) -> None:
    """Stop the pre-merge gate and delete its verdict file with SIGTERM/SIGHUP/SIGINT held, then restore the ship's
    earlier dispositions (`previous_ship`: signal -> handler, from `_install_terminate_handlers`; a bare handler is the
    SIGTERM one); a signal that arrived meanwhile is acted on only after the cleanup has finished.

    A deferring handler, not a blocked signal mask: the mask is per thread and the runner thread would still take the
    signal and run the raising handler in the main thread, in the middle of this cleanup."""
    if previous_ship is None:
        previous_ship = {}
    elif not isinstance(previous_ship, dict):
        previous_ship = {signal.SIGTERM: previous_ship}
    held = []
    previous = {}
    for signum in (*TERMINATING_SIGNALS, signal.SIGINT):
        try:
            previous[signum] = signal.signal(signum, lambda n, frame: held.append(n))
        except ValueError:  # not the main thread: the caller owns signal handling
            pass
    try:
        if pregate is not None:
            pregate.close()
        pregate_path.unlink(missing_ok=True)
    finally:
        for signum, handler in previous.items():
            restored = previous_ship.get(signum)
            signal.signal(signum, restored if restored is not None else handler)
        if held:
            raise _ShipTerminated("ship terminated by signal " + str(held[0]))


PR_CLOSE_TIMEOUT_S = 60


def _close_failed_pr(url: str, branch: str, comment: str) -> None:
    """Best-effort, bounded cleanup of an early PR when a pre-merge gate fails."""
    for argv in (["gh", "pr", "close", url, "--comment", comment],
                 ["git", "push", "-q", "origin", "--delete", branch]):
        try:
            subprocess.run(argv, cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=PR_CLOSE_TIMEOUT_S)
        except (subprocess.SubprocessError, OSError):
            pass


def _pr_body(branch: str, commits: str, notes: str) -> str:
    return ("## What changed\n" + commits + "\n\n## Checks before merge\n"
            "- Java: `:service:test :worker:test :architecture-tests:test` (reviewer, locally)\n"
            "- Frontend: `tsc`, `vitest`, `build` where the lane touched `ui2/frontend`\n"
            "- Repository privacy gate: PASS\n"
            "- Migrations (if any): dry-run in BEGIN/ROLLBACK on the live database\n"
            + (("\n## Notes\n" + notes + "\n") if notes else "")
            + "\nMerged by the engineering session after the checks passed (PO decision 2026-09-30, option a); "
              "deploy and the in-cluster e2e result follow as a PR comment.\n")


def _record_preview_failures(failed_tests: list, repo: Path, commit: str) -> None:
    """Failed preview e2e tests into the ship's structured failure record (NEXUS_FAILURES_JSON, set by shipq3.sh; lane
    G1616): spec, line, title and the screen/route the spec visits, read from the shipped commit. Never fails the ship."""
    record = os.environ.get("NEXUS_FAILURES_JSON")
    if not record or not failed_tests:
        return
    try:
        sys.path.insert(0, str(REPO_ROOT / "tools" / "testreport"))
        import failure_record  # noqa: PLC0415 -- optional helper, loaded only when a preview failed
        lines = ["PREVIEW E2E FAILED TEST: " + t for t in failed_tests]
        records = failure_record.enrich(failure_record.preview_records("\n".join(lines)),
                                        failure_record.Tree(str(repo), commit))
        failure_record.update(record, records, "preview")
    except Exception:  # noqa: BLE001 -- the record is diagnostics; the ship verdict stands without it
        pass


def _e2e_env(selection: dict) -> dict:
    """The environment of a ship's e2e run: NEXUS_E2E_GREP names the tests of the touched modules (module_affinity.py) only
    when the selection narrows; any grep inherited from the caller is dropped so a stale one never narrows a run."""
    env = {key: value for key, value in os.environ.items() if key != "NEXUS_E2E_GREP"}
    if selection.get("mode") == "selected" and selection.get("grep"):
        env["NEXUS_E2E_GREP"] = selection["grep"]
    return env


def _preview_e2e(repo: Path, commit: str) -> None:
    start = time.monotonic()
    try:
        # The gate also works before its first merge: main may not contain the wrapper yet.
        wrapper = _git("show", commit + ":tools/e2e/hosta_preview_e2e.sh", cwd=repo)
        argv = ["bash", "-s", "--", "--repo", str(repo), "--commit", commit]
        # The tree hash lets the host record which images this preview built and verified, so the production deploy
        # of an identical tree can reuse them (run_build.sh -> hosta_restamp_image.py). A wrapper from before that
        # change does not know the flag; it is only passed to a wrapper that does.
        tree = _git("rev-parse", commit + "^{tree}", cwd=repo, check=False)
        if "--tree" in wrapper and re.fullmatch(r"[0-9a-f]{40}", tree or ""):
            argv += ["--tree", tree]
        result = subprocess.run(argv, input=wrapper, capture_output=True, text=True, timeout=PREVIEW_TIMEOUT_S)
        # The wrapper returns timings, masked API diagnostics and a derived verdict.
        failed_tests = []
        last_phase = "no phase"
        verdict = False
        for line in result.stdout.splitlines():
            verdict = verdict or line == "PREVIEW E2E: PASS" or line.startswith("PREVIEW E2E: FAIL")
            # Failed test titles (spec:line and the title written in the spec file) and counts only; no log text.
            if (re.fullmatch(r"PREVIEW E2E FAILED TEST: e2e/[A-Za-z0-9_.-]+\.spec\.ts:\d+ [^\r\n]{1,300}", line)
                    or re.fullmatch(r"PREVIEW E2E COUNTS: failed=(\d+|\?) passed=(\d+|\?) flaky=(\d+|\?)", line)):
                if line.startswith("PREVIEW E2E FAILED TEST: "):
                    if len(failed_tests) >= 20:
                        continue
                    failed_tests.append(line[len("PREVIEW E2E FAILED TEST: "):])
                print(line, flush=True)
            elif (re.fullmatch(r"TIMING preview_[a-z_0-9]+ [0-9.]+", line)
                    or re.fullmatch(r"PREVIEW IMAGES: tree=[0-9a-f]{40} service=sha256:[0-9a-f]{64} e2e=sha256:[0-9a-f]{64}", line)
                    or re.fullmatch(r"PREVIEW DB SOURCE: (golden|live) reason=[A-Z_]+", line)
                    or line.startswith(("PREVIEW STEP: ", "PREVIEW E2E: FAIL"))):
                print(line, flush=True)
                if line.startswith("TIMING "):
                    last_phase = line.split()[1]
        if not verdict:
            # The output was cut (ssh 255 = the connection) or the wrapper died: ship-runner.sh reads "E2E: INFRA" as an
            # infrastructure failure. Only the exit code is printed; the ssh error text may hold an address.
            print(f"PREVIEW E2E: INFRA output ended after {last_phase}, exit {result.returncode}", flush=True)
        if result.returncode != 0 or "PREVIEW E2E: PASS" not in result.stdout.splitlines():
            _record_preview_failures(failed_tests, repo, commit)
            reason = ("; first failed test: " + failed_tests[0]) if failed_tests else ""
            raise SystemExit("preview e2e failed" + reason + "; stopped before PR merge")
        print("PREVIEW E2E: PASS", flush=True)
    finally:
        print(f"TIMING preview_total {time.monotonic() - start:.3f}", flush=True)


# Two locks (2026-11-23, pipelined ships): ship-preview.lock serialises the part before the merge (rebase, preview,
# pull request, checks); ship.lock serialises merge + deploy + production e2e. A ship takes the preview lock, and just
# before its merge takes the deploy lock and hands the preview lock to the next ship. So ship B previews while ship A
# deploys, and merges only after A has finished. One lock around the whole ship made a pipelined runner wait anyway.
_DEPLOY_LOCK = None


def _wait_lock(handle, minutes: int, label: str) -> bool:
    deadline = time.monotonic() + minutes * 60
    while True:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            handle.seek(0)
            owner = handle.read().strip() or "another task"
            print(f"waiting for {owner} {label}", flush=True)
            time.sleep(min(60, remaining))


def _claim(handle, name: str) -> None:
    handle.seek(0)
    handle.truncate()
    handle.write(name)
    handle.flush()


def _acquire_deploy_lock(preview_handle=None, name: str = "unknown task") -> None:
    """Take the merge/deploy lock (waiting for the ship ahead to finish), then release the preview lock."""
    global _DEPLOY_LOCK
    if _DEPLOY_LOCK is not None:
        return
    handle = (STATE_DIR / "ship.lock").open("a+")
    if not _wait_lock(handle, 150, "ship"):
        handle.close()
        raise SystemExit("the ship ahead still holds the deploy lock after 150 min; not merged")
    _claim(handle, name)
    _DEPLOY_LOCK = handle
    if preview_handle is not None:
        fcntl.flock(preview_handle, fcntl.LOCK_UN)


def cmd_ship(args: argparse.Namespace) -> int:
    global _DEPLOY_LOCK, _PREVIEW_LOCK_HANDLE, _SHIP_NAME, _MISSING_CHECK_PUSH
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    name = args.task or args.branch or "unknown task"
    with (STATE_DIR / "ship-preview.lock").open("a+") as preview:
        if not _wait_lock(preview, 45, "preview"):
            return 3
        _claim(preview, name)
        _PREVIEW_LOCK_HANDLE, _SHIP_NAME = preview, name
        try:
            return _ship(args)
        finally:
            _PREVIEW_LOCK_HANDLE = None
            if _DEPLOY_LOCK is not None:
                _DEPLOY_LOCK.close()
                _DEPLOY_LOCK = None


_PREVIEW_LOCK_HANDLE = None
_SHIP_NAME = "unknown task"


def _host_mirror_url() -> str:
    """ssh URL of the host's bare repository; the host itself is local configuration, never a repository literal."""
    host = _host()
    if not host:
        raise SystemExit("set NEXUS_HOST or write user@host to ~/.config/nexus/hosta")
    return "ssh://" + host + HOST_BARE_REPO


def _ship(args: argparse.Namespace) -> int:
    """Ship through a pull request (PO 2026-09-30): push the lane branch, open a PR, merge it, deploy from main."""
    skip_security = getattr(args, "skip_security", None)
    skip_preview = getattr(args, "no_preview_e2e", None)
    if skip_preview is not None:
        if not skip_preview.strip() or len(skip_preview) > 200 or any(ord(c) < 32 for c in skip_preview):
            raise SystemExit("--no-preview-e2e requires a nonempty, single-line reason (maximum 200 characters)")
        print("PREVIEW E2E SKIPPED: " + skip_preview, flush=True)
    skip_checks = getattr(args, "skip_checks", None)
    if skip_checks is not None:
        if not skip_checks.strip() or len(skip_checks) > 200 or any(ord(c) < 32 for c in skip_checks):
            raise SystemExit("--skip-checks requires a nonempty, single-line reason (maximum 200 characters)")
        print("EMERGENCY: PULL REQUEST CHECKS NOT AWAITED: " + skip_checks, flush=True)
    if skip_security is not None:
        if not skip_security.strip() or len(skip_security) > 200 or any(ord(c) < 32 for c in skip_security):
            raise SystemExit("--skip-security requires a nonempty, single-line reason (maximum 200 characters)")
        print("EMERGENCY: SECURITY GATE SKIPPED: " + skip_security, flush=True)
    if _git("status", "--porcelain", "--untracked-files=no"):
        raise SystemExit("main checkout has uncommitted tracked changes; commit or set them aside first")
    _git("fetch", "-q", "origin")
    _git("checkout", "-q", "main")
    _git("merge", "-q", "--ff-only", "origin/main")
    if args.task:
        r = _load(args.task)
        if _phase(r) == "running":
            raise SystemExit("task still running")
        wt, branch = Path(r["worktree"]), r["branch"]
        if _git("status", "--porcelain", "--untracked-files=no", cwd=wt, check=False):
            raise SystemExit("lane has uncommitted changes; review and commit them first")
        ok, _ = _rebase_dropping_empty_commits(wt)
        if not ok:
            subprocess.run(["git", "rebase", "--abort"], cwd=str(wt), capture_output=True)
            raise SystemExit("lane does not rebase cleanly onto origin/main; resolve in the worktree first")
    elif args.branch:
        branch = args.branch
        ok, _ = _rebase_dropping_empty_commits(REPO_ROOT, branch)
        _git("checkout", "-q", "main")
        if not ok:
            subprocess.run(["git", "rebase", "--abort"], cwd=str(REPO_ROOT), capture_output=True)
            raise SystemExit("branch does not rebase cleanly onto origin/main")
    else:
        raise SystemExit("ship needs --task or --branch (nothing goes to main without a pull request)")
    if _git("rev-list", "--count", "origin/main.." + branch) == "0":
        raise SystemExit("nothing to ship: the branch has no commits beyond origin/main")
    # The gate scans the branch being shipped (a detached worktree of it), never the main checkout: on 2026-10-16
    # a finding passed this gate because it scanned main and was caught only by the HOST-A pre-receive hook.
    gate_tree = Path(tempfile.mkdtemp(prefix="ship-privacy-"))
    try:
        _git("worktree", "add", "-q", "--detach", str(gate_tree), branch)
        gate = subprocess.run([sys.executable, "tools/privacy/repository_privacy_check.py"], cwd=str(gate_tree),
                              capture_output=True, text=True)
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(gate_tree)], cwd=str(REPO_ROOT),
                       capture_output=True)
    if gate.returncode != 0 or "Gate:                 PASS" not in gate.stdout:
        raise SystemExit("privacy gate did not pass on the shipped branch; nothing pushed")
    _stop_on_dirty_host_tree(branch)
    fast_path = False
    frontend_path = False
    module_plan = {"all": True, "targets": (), "modules": [], "why": "every target"}
    e2e_selection = {"mode": "all", "modules": [], "grep": None, "why": "no narrowing"}
    if getattr(args, "full", False) or getattr(args, "no_fast_path", False):
        print(json.dumps({"ship_path": "full", "why": "--full requested" if getattr(args, "full", False)
                          else "--no-fast-path requested"}), flush=True)
        module_plan["why"] = "--full requested" if getattr(args, "full", False) else "--no-fast-path requested"
    else:
        verdict = _change_verdict(branch)
        module_plan = deploy_plan(verdict["paths"])
        if "irregular_file" in verdict["classes"]:
            module_plan.pop("e2e_only", None)       # a link or an odd mode is not a plain e2e source: roll as before
        e2e_selection = module_affinity.e2e_select(verdict["paths"])
        if verdict["kind"] == "docs_only":
            fast_path = True
            paths = verdict["paths"]
            secret_scan = _gitleaks_added_content(branch)
            print(json.dumps({
                "fast_path": "docs_only", "files": len(paths), "privacy_gate": "pass", "gitleaks": secret_scan,
                "preview": "skipped", "image_build": "skipped", "deploy": "skipped",
                "not_deployed_until_next_code_deploy": sorted(
                    p for p in paths if p in IMAGE_BAKED_PROJECT_FILES or p.startswith(IMAGE_BAKED_PROJECT_PREFIXES))[:10],
            }), flush=True)
            print(json.dumps({"ship_path": "docs_only", "why": verdict["why"]}), flush=True)
        elif verdict["kind"] == "frontend" and (module_plan["all"] or module_plan["targets"] not in (FRONTEND_DEPLOY_TARGETS, ())):
            # The map no longer sends these frontend paths to the service alone: the general rule decides.
            print(json.dumps({"fast_path": "not_applicable", "first_paths": [], "classes": {}}), flush=True)
            print(json.dumps({"ship_path": "full", "why": "frontend change, but the module map reaches "
                              + ("every target" if module_plan["all"] else ",".join(module_plan["targets"]))}), flush=True)
        elif verdict["kind"] == "frontend":
            current, detail = _deployed_state_check(branch)
            if current:
                frontend_path = True
                secret_scan = _gitleaks_added_content(branch)
                print(json.dumps({
                    "fast_path": "frontend", "files": len(verdict["paths"]), "frontend_files": verdict["frontend_files"],
                    "privacy_gate": "pass", "gitleaks": secret_scan, "preview": "kept", "early_pr": True,
                    "deploy_targets": [] if module_plan.get("e2e_only") else list(FRONTEND_DEPLOY_TARGETS),
                    "packet_analysis_image": "skipped",
                    "other_modules": detail,
                }), flush=True)
                print(json.dumps({"ship_path": "frontend", "why": verdict["why"]}), flush=True)
            else:
                print(json.dumps({"fast_path": "not_applicable", "first_paths": [], "classes": {}}), flush=True)
                print(json.dumps({"ship_path": "full", "why": "frontend-only change, but the other modules are not "
                                  "provably current: " + detail}), flush=True)
        else:
            print(json.dumps({"fast_path": "not_applicable", "first_paths": verdict["offenders"][:3],
                              "classes": verdict["classes"]}), flush=True)
            print(json.dumps({"ship_path": "full", "why": verdict["why"]}), flush=True)
        if not fast_path:
            print(json.dumps({"deploy_plan": "all" if module_plan["all"] else list(module_plan["targets"]),
                              "modules": module_plan["modules"], "why": module_plan["why"][:300]}), flush=True)
    run_preview = skip_preview is None and not fast_path
    candidate_repo = wt if args.task else REPO_ROOT
    # The one commit this ship checks and merges (2026-11-23): the preview, the pre-merge security gate, the push and
    # `gh pr merge --match-head-commit` all use it, so a branch that moves meanwhile can never merge unchecked.
    ship_commit = _git("rev-parse", branch)

    def push_empty_commit() -> None:
        """Class 35 fallback: one `--allow-empty`-style commit (same tree) on the branch, pushed with retry; the ship
        then checks and merges that commit. The tree is unchanged, so the preview and security verdicts still hold."""
        nonlocal ship_commit
        tree = _git("rev-parse", ship_commit + "^{tree}")
        new = _git("commit-tree", tree, "-p", ship_commit, "-m", "Empty commit: re-trigger pull request checks")
        _push_empty_with_retry(["push", "-q", "--force-with-lease=refs/heads/" + branch + ":" + ship_commit, "origin",
                          new + ":refs/heads/" + branch])
        _git("update-ref", "refs/heads/" + branch, new, ship_commit)
        ship_commit = new

    def open_pull_request() -> str:
        _push_with_retry("-q", "--force-with-lease", "origin", ship_commit + ":refs/heads/" + branch)
        commits = _git("log", "--format=- %s", "origin/main.." + branch)
        title = args.title or _git("log", "-1", "--format=%s", branch)
        body = _pr_body(branch, commits, args.notes or "")
        if fast_path:
            body += ("\nDocs-only change (every changed path is documentation or project-state text): the isolated "
                     "preview, the image build and the production deploy were skipped by design; the privacy gate and "
                     "the GitHub checks gate the merge.\n")
        if module_plan.get("e2e_only"):
            body += ("\nE2e-runner-only change (nothing but ui2/frontend/e2e reaches an image): the e2e runner image is "
                     "rebuilt and no workload is rolled out.\n")
        elif frontend_path:
            body += ("\nFrontend-only change (every changed path is frontend source, tests or e2e under ui2/frontend, or "
                     "documentation): tsc, vitest, the isolated preview e2e, GitHub's checks (including the Java "
                     "suites), the rollback snapshot, the security gate on the service image and the production e2e all "
                     "run; only ui2-service is rolled out and no Packet Analysis image is built.\n")
        pr = subprocess.run(["gh", "pr", "create", "--base", "main", "--head", branch, "--title", title,
                             "--body", body], cwd=str(REPO_ROOT), capture_output=True, text=True)
        found = pr.stdout.strip().splitlines()[-1] if pr.returncode == 0 else ""
        if not found:
            existing = subprocess.run(["gh", "pr", "view", branch, "--json", "url", "-q", ".url"],
                                      cwd=str(REPO_ROOT), capture_output=True, text=True)
            found = existing.stdout.strip()
        if not found:
            raise SystemExit("could not open the pull request: " + (pr.stderr.strip()[-300:] or "unknown"))
        return found

    # Default order (unchanged): the isolated preview passes BEFORE anything is pushed or a pull request exists.
    # --early-pr (opt-in) pushes and opens the pull request first, so GitHub's `validate` check (about 95 s) runs while
    # the preview does; a failed preview then closes the pull request and deletes the pushed branch.
    # The frontend path always opens the pull request early: GitHub's validate (about 95 s, and the Java suites this path
    # does not run locally) then overlaps the preview instead of following it.
    # 2026-11-15: early PR is now the default for every previewed ship (the 334 s checks wait of 2026-11-14 ran after the
    # 564 s preview although GitHub only needs the pushed branch); `--no-early-pr` restores push-after-preview.
    early_pr = (not bool(getattr(args, "no_early_pr", False)) or bool(getattr(args, "early_pr", False))
                or frontend_path) and run_preview
    pregate_tree = _git("rev-parse", ship_commit + "^{tree}")
    pregate_path = _security_verdict_path(ship_commit)
    # The pregate needs the preview's image; without a preview (or with the emergency skip) the deploy gate runs alone.
    # Off by default since the PO decision record 2026-12-02 (3): the deploy gate on the production image stays.
    run_pregate = run_preview and skip_security is None and _premerge_pregate_enabled()
    pregate = None
    url = ""
    previous_ship = _install_terminate_handlers()
    try:
        url = open_pull_request() if early_pr else ""
        if run_pregate:
            pregate = _start_security_pregate(candidate_repo, ship_commit, pregate_tree, pregate_path)
        if run_preview:
            try:
                # Structural/template/worker changes need the same gate as frontend changes.
                _preview_e2e(candidate_repo, ship_commit)
            except _ShipTerminated:
                raise
            except SystemExit:
                if early_pr:
                    _close_failed_pr(url, branch, "Closed by the ship: the isolated preview e2e did not pass.")
                raise
        if not url:
            url = open_pull_request()
        pretest_file = getattr(args, "await_pretest", None)
        if pretest_file:
            try:
                _await_pretest(pretest_file)
            except _ShipTerminated:
                raise
            except SystemExit:
                _close_failed_pr(url, branch,
                                 "Closed by the ship: the unit tests that ran beside the preview did not pass.")
                raise
        if run_pregate:
            try:
                _await_security_verdict(pregate_path, ship_commit, pregate_tree)
            except _ShipTerminated:
                raise
            except SystemExit:
                _close_failed_pr(url, branch,
                                 "Closed by the ship: the security gate that ran beside the preview did not pass.")
                raise
    finally:
        # Every way out (a failed preview or pretest, no verdict, SIGINT/SIGTERM/SIGHUP, a pass) stops the remote gate,
        # waits for its runner thread, and only then deletes the verdict file the thread can no longer recreate.
        _close_security_pregate(pregate, pregate_path, previous_ship)
    # Merge only after GitHub's own checks have passed (2026-11-03: the merge used to run 4 s after PR creation).
    # The wait comes BEFORE the deploy lock (2026-11-24 review): a slow or stuck check (up to 45 min) must hold only this
    # ship's preview lock, never the deploy lock that every other ship's merge and deploy queue behind.
    _MISSING_CHECK_PUSH = push_empty_commit     # one ship per process; _wait_for_checks reads it
    if skip_checks is None:
        if _pr_checks_advisory():
            # PO 2026-12-05: GitHub's checks are tracking only. What proves the code works (harness/pretest, build,
            # deploy, production e2e with automatic rollback) still gates; a red check is fixed forward.
            print(json.dumps({"checks": "advisory", "pr": url}), flush=True)
        else:
            _wait_for_checks(url)
    # Pipelined ships: wait here (not before the preview) for the ship ahead to finish its deploy.
    if _PREVIEW_LOCK_HANDLE is not None:
        _acquire_deploy_lock(_PREVIEW_LOCK_HANDLE, _SHIP_NAME)
    # The branch must still be the commit that was previewed and scanned; GitHub enforces the same for the PR head.
    if _git("rev-parse", branch) != ship_commit:
        raise SystemExit("branch moved after the preview and security gate checked " + ship_commit[:12] + "; not merged")
    # No --delete-branch: gh would delete the local branch a lane worktree still has checked out.
    merge = _merge_pull_request(url, head=ship_commit)
    if merge.returncode != 0:
        raise SystemExit("pull request not merged (" + url + "): " + _explain_merge_failure(merge.stderr))
    subprocess.run(["git", "push", "-q", "origin", "--delete", branch], cwd=str(REPO_ROOT), capture_output=True)
    _git("fetch", "-q", "origin")
    _git("merge", "-q", "--ff-only", "origin/main")
    _git("push", "-q", "--receive-pack=" + HOST_RECEIVE_PACK, _host_mirror_url(), "main")
    print(json.dumps({"pr": url, "merged": _git("rev-parse", "--short", "HEAD")}), flush=True)
    if fast_path:
        print(json.dumps({"fast_path": "docs_only", "deployed": False, "pr": url}), flush=True)
        subprocess.run(["gh", "pr", "comment", url, "--body",
                        "Merged on the docs-only fast path: no preview, image build or deploy ran."],
                       cwd=str(REPO_ROOT), capture_output=True, text=True)
        if args.task and Path(r["worktree"]).exists():
            args.force = True
            cmd_clean(args)
        return 0
    # Only the rollout waits for its slot at a job window start (PO decision record 2026-12-02 (2)); the merge never holds.
    _rollout_slot_wait()
    deploy_started = time.monotonic()
    if frontend_path and not module_plan.get("e2e_only"):
        _log_deploy_targets(FRONTEND_DEPLOY_TARGETS, len(ALL_DEPLOY_TARGETS), "frontend fast path: " + module_plan["why"])
        _deploy(skip_security, targets=FRONTEND_DEPLOY_TARGETS, packet_analysis_image=False)
    else:
        # Probed now, under the deploy lock: the fleet state the rollout starts from, not the one before the preview.
        selection = select_deploy_targets(module_plan, ship_commit)
        if selection.get("e2e_image"):
            _log_deploy_targets((), len(ALL_DEPLOY_TARGETS), selection["why"])
            _deploy(skip_security, targets=E2E_IMAGE_ONLY_TARGETS, packet_analysis_image=False)
        elif selection.get("none"):
            # PO 2026-12-05: no path of the change is in an image; nothing is rolled. The production e2e below still runs.
            _log_deploy_targets((), len(ALL_DEPLOY_TARGETS), selection["why"])
            merged_commit = _git("rev-parse", "HEAD")
            if _refresh_host_tree(merged_commit):
                print("DEPLOY: none (no runtime path); host tree refreshed to " + merged_commit[:12], flush=True)
            else:
                # Fail toward deploying: the full rollout updates the tree as it always did.
                print("DEPLOY: host tree refresh failed; full deploy instead", flush=True)
                _log_deploy_targets(ALL_DEPLOY_TARGETS, len(ALL_DEPLOY_TARGETS), "every target: tree refresh failed")
                _deploy(skip_security)
        elif selection["all"]:
            _log_deploy_targets(ALL_DEPLOY_TARGETS, len(ALL_DEPLOY_TARGETS), "every target: " + selection["why"])
            _deploy(skip_security)
        else:
            chosen = selection["targets"]
            _log_deploy_targets(chosen, len(ALL_DEPLOY_TARGETS), selection["why"])
            _deploy(skip_security, targets=chosen, packet_analysis_image="packet-analysis" in chosen,
                    script_exec_image="script-runner" in chosen)
    print(f"TIMING ship_deploy {time.monotonic() - deploy_started:.0f}", flush=True)
    # The in-cluster e2e screen suite after every deploy (PO 2026-09-27); a failure is reported, not rolled back.
    e2e_started = time.monotonic()
    if not getattr(args, "full", False):
        print(json.dumps({"e2e_select": e2e_selection["mode"], "modules": e2e_selection["modules"],
                          "why": e2e_selection["why"][:200]}), flush=True)
    e2e = subprocess.run(["bash", "tools/e2e/hosta_e2e.sh", "--full" if getattr(args, "full", False) else "--quick"],
                         cwd=str(REPO_ROOT), capture_output=True, text=True, env=_e2e_env(e2e_selection))
    print(f"TIMING ship_e2e {time.monotonic() - e2e_started:.0f}", flush=True)
    lines = [l for l in e2e.stdout.splitlines() if l.strip()]
    if e2e.returncode == 0 and "E2E: PASS" in e2e.stdout:
        verdict = "pass"
    elif any(l.strip().startswith("E2E: INFRA") for l in lines):
        verdict = "INFRA"
    else:
        verdict = "FAIL"
    print(json.dumps({"e2e": verdict, "summary": lines[-6:]}))
    if verdict == "FAIL":
        # Spec file:line of each failed test (no titles, no page text): shipq3.sh compares them with the rollback's e2e to
        # tell an environment failure from a lane failure (PO 2026-12-05; tools/delivery/ops/env_blame.py).
        for spec in failed_e2e_specs(e2e.stdout):
            print("E2E FAILED TEST: " + spec, flush=True)
    subprocess.run(["gh", "pr", "comment", url, "--body",
                    "Deployed to HOST-A. In-cluster e2e: **" + verdict + "** (" + (lines[-2] if len(lines) > 1 else "") + ")"],
                   cwd=str(REPO_ROOT), capture_output=True, text=True)
    integration_ok = True
    if getattr(args, "full", False):
        integration = subprocess.run(["bash", "tools/delivery/hosta_integration.sh"], cwd=str(REPO_ROOT),
                                     capture_output=True, text=True)
        integration_ok = integration.returncode == 0 and "INTEGRATION: PASS" in integration.stdout
        summary = "PASS" if integration_ok else "FAIL"
        print(json.dumps({"integration": summary}))
        subprocess.run(["gh", "pr", "comment", url, "--body",
                        "Full ship: ephemeral PostgreSQL 16 integration tests: **" + summary + "**."],
                       cwd=str(REPO_ROOT), capture_output=True, text=True)
    if args.task and Path(r["worktree"]).exists():
        args.force = True
        cmd_clean(args)
    return 0 if verdict == "pass" and integration_ok else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="standalone_orchestrate", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("start")
    s.add_argument("--task", required=True)
    s.add_argument("--model", choices=MODELS, default="gpt-6.1-sol", help="worker model (default: %(default)s)")
    s.add_argument("--effort", default="medium", choices=["minimal", "low", "medium", "high"])
    s.add_argument("--brief", required=True, help="brief file, or - for stdin")
    s.add_argument("--max-parallel", type=int, choices=range(1, 7), default=4)
    s.add_argument("--base", default=None, help="base commit-ish (default origin/main)")
    s.add_argument("--network", action="store_true", help="allow the worker's commands network access (default off)")
    for name in ("status",):
        q = sub.add_parser(name)
        q.add_argument("--task")
    w = sub.add_parser("wait")
    w.add_argument("--task", required=True)
    w.add_argument("--timeout", type=int, default=540)
    for name in ("result", "stop"):
        q = sub.add_parser(name)
        q.add_argument("--task", required=True)
    sh = sub.add_parser("ship")
    sh.add_argument("--task")
    sh.add_argument("--branch", help="ship a local branch (a reviewer hotfix) through a pull request")
    sh.add_argument("--title")
    sh.add_argument("--full", action="store_true", help="run every-tab/latency E2E and real PostgreSQL integration tests")
    sh.add_argument("--skip-checks", metavar="REASON",
                    help="emergency: merge without waiting for GitHub's checks; a reason is mandatory and printed")
    sh.add_argument("--early-pr", action="store_true",
                    help="push and open the pull request before the preview so GitHub's checks run during it "
                         "(now the default for every previewed ship; kept for compatibility)")
    sh.add_argument("--no-early-pr", action="store_true",
                    help="push nothing until the preview has passed (the early pull request is the default)")
    sh.add_argument("--no-fast-path", action="store_true",
                    help="never take the docs-only or frontend fast path (preview, image build and the full deploy always run)")
    sh.add_argument("--await-pretest", metavar="FILE",
                    help="unit tests run in parallel with the preview; merge only after FILE's first line is PASS "
                         "(FAIL, a missing verdict or a timeout stops the ship and closes the pull request)")
    sh.add_argument("--notes", help="extra lines for the PR body (live validation, measurements)")
    sh.add_argument("--skip-security", metavar="REASON", help="emergency bypass; a reason is mandatory and printed")
    preview = sh.add_mutually_exclusive_group()
    preview.add_argument("--preview-e2e", action="store_true",
                         help="isolated pre-merge quick e2e (enabled by default for every ship)")
    preview.add_argument("--no-preview-e2e", metavar="REASON", help="skip preview e2e with a recorded reason")
    c = sub.add_parser("clean")
    c.add_argument("--task", required=True)
    c.add_argument("--force", action="store_true")
    cl = sub.add_parser("classify", help="print the ship path a branch qualifies for (read-only)")
    cl.add_argument("--branch", required=True)
    cl.add_argument("--check-deployed", action="store_true",
                    help="also require the other modules to run commits that differ from the branch in frontend/docs only")
    cl.add_argument("--two-dot", action="store_true", help="diff against origin/main directly (branch already rebased)")
    args = p.parse_args(argv)
    return {"start": cmd_start, "status": cmd_status, "wait": cmd_wait, "result": cmd_result,
            "stop": cmd_stop, "clean": cmd_clean, "ship": cmd_ship, "classify": cmd_classify}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
