"""ship-runner.sh, b-review.sh, status.sh, watch-check.sh, counters (tools/delivery/ops)."""
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_ops_support import OPS, OpsEnv  # noqa: E402

LANE = "20261124-1200-G7-D3-p1-sample"


@pytest.fixture
def ops(tmp_path):
    e = OpsEnv(tmp_path)
    e.git_repo(e.repo)
    (e.state / "lane-common-rules.md").write_text("## Common rules\n")
    for sub in ("done", "failed", "held", "inflight"):   # ship_main creates these when the loop starts
        (e.sq / sub).mkdir(exist_ok=True)
    return e


def inflight(ops, batch, names, out_lines, extra=""):
    d = ops.sq / "inflight" / batch
    d.mkdir(parents=True)
    for n in names:
        (d / f"{n}.ship").write_text(f"branch=lane/q-{n}\nname={n}\n{extra}")
    (ops.logs / f"ship-{batch}.out").write_text("\n".join(out_lines) + "\nDONE\n")


def run_finish(ops, batch, pre=""):
    r = ops.source("ship-runner.sh", f'{pre}\nfinish_batch {batch}')
    assert r.returncode == 0, r.stderr
    return r.stdout


# ---- state-sync trigger replaced by a no-op hook -------------------------------------------------------------------

def test_shipped_batches_never_queue_a_state_sync_lane(ops):
    for i in range(5):
        inflight(ops, f"B{i}", [f"{LANE}-{i}"], [f"SHIPPED batch/B{i} 12:00"])
        out = run_finish(ops, f"B{i}")
        assert f"SHIPPED batch/B{i}" in out
    assert list(ops.lq.glob("*state-sync*")) == [] and not (ops.sq / ".since-state-sync").exists()
    assert len(list((ops.sq / "done").glob("*.ship"))) == 5


def test_the_record_fold_hook_is_called_once_per_shipped_batch_and_is_a_no_op_by_default(ops):
    inflight(ops, "B1", [LANE], ["SHIPPED batch/B1 12:00"])
    out = run_finish(ops, "B1", pre='record_fold_hook() { echo "HOOK $1"; }')
    assert f"HOOK {LANE}" in out
    body = ops.source("ship-runner.sh", 'declare -f record_fold_hook').stdout
    assert re.fullmatch(r"record_fold_hook \(\) \{ :;? \}", re.sub(r"\s+", " ", body).strip())


# ---- the shared folder follows every deploy (PO 2026-12-24) ----------------------------------------------------------

def shared_folder(ops, tmp_path):
    def git(cwd, *args):
        done = subprocess.run(["git", "-C", str(cwd), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                              capture_output=True, text=True, env=dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull))
        assert done.returncode == 0, done.stderr
        return done.stdout.strip()
    origin, folder = tmp_path / "origin", tmp_path / "shared"
    origin.mkdir()
    git(origin, "init", "-q", "-b", "main")
    (origin / "AGENTS.md").write_text("old rule\n")
    git(origin, "add", ".")
    git(origin, "commit", "-qm", "first")
    git(tmp_path, "clone", "-q", str(origin), str(folder))
    git(folder, "checkout", "-q", "--detach")
    (origin / "AGENTS.md").write_text("new rule\n")
    (origin / "code.txt").write_text("code\n")
    git(origin, "add", ".")
    git(origin, "commit", "-qm", "second")
    return git, origin, folder


def test_a_shipped_batch_moves_the_shared_folder_and_names_the_changed_rules(ops, tmp_path):
    git, origin, folder = shared_folder(ops, tmp_path)
    (folder / "local-note.txt").write_text("kept\n")
    inflight(ops, "B1", [LANE], ["SHIPPED batch/B1 12:00"])
    out = run_finish(ops, "B1", pre=f'export NEXUS_SHARED_CHECKOUT="{folder}"')
    assert git(folder, "rev-parse", "HEAD") == git(origin, "rev-parse", "main")
    assert "rules changed: AGENTS.md" in out and "code.txt" not in out
    assert (folder / "AGENTS.md").read_text() == "new rule\n" and (folder / "local-note.txt").read_text() == "kept\n"


@pytest.mark.parametrize("case,reason", [("branch", "on a branch"), ("edit", "tracked changes"),
                                         ("commit", "commits that are not on main"), ("untracked", "an untracked file is in the way")])
def test_a_shared_folder_with_own_work_is_reported_and_left_alone(ops, tmp_path, case, reason):
    git, _, folder = shared_folder(ops, tmp_path)
    if case == "branch":
        git(folder, "checkout", "-q", "main")
    elif case == "untracked":
        (folder / "code.txt").write_text("mine\n")
    else:
        (folder / "AGENTS.md").write_text("mine\n")
        if case == "commit":
            git(folder, "commit", "-qam", "mine")
    before = git(folder, "rev-parse", "HEAD"), git(folder, "status", "--porcelain")
    out = ops.source("ship-runner.sh", "refresh_shared_checkout", extra_env={"NEXUS_SHARED_CHECKOUT": str(folder)}).stdout
    assert f"ALERT SHARED FOLDER not moved: {reason}" in out
    assert (git(folder, "rev-parse", "HEAD"), git(folder, "status", "--porcelain")) == before


def test_the_shared_folder_step_is_off_without_its_setting(ops):
    assert "SHARED FOLDER" not in ops.source("ship-runner.sh", "refresh_shared_checkout").stdout


# ---- failure handling stays as before, and gives up loudly ---------------------------------------------------------

def test_a_failed_single_lane_goes_to_failed_with_one_fix_lane(ops):
    inflight(ops, "B2", [LANE], ["FAILED batch/B2: unit tests did not pass (FAIL FooTest.bar)"],
             extra="allow_paths=1\napproved=po\nprio=1\n")
    run_finish(ops, "B2")
    assert (ops.sq / "failed" / f"{LANE}.ship").exists()
    briefs = list(ops.lq.glob("*-fix-*.brief"))
    assert len(briefs) == 1 and "make lane" in briefs[0].read_text()
    meta = briefs[0].with_suffix(".meta").read_text()
    assert f"base=lane/q-{LANE}" in meta and "claude_model=sonnet" in meta
    # Class 6 (PO decision record 2026-12-02): the fix lane never inherits the person's approvals.
    assert "allow_paths" not in meta and "approved" not in meta and "prio" not in meta


def test_a_failed_fix_lane_gets_no_second_fix_and_an_alert(ops):
    name = "20261124-1300-G8-D4-fix-20261124-1200-G7-D3-p1-sample"
    inflight(ops, "B3", [name], ["FAILED batch/B3: unit tests did not pass (FAIL X)"])
    out = run_finish(ops, "B3")
    assert "ALERT no second fix" in out and (ops.sq / "failed" / f"{name}.ship").exists()
    assert list(ops.lq.glob("*.brief")) == []


def test_two_infrastructure_failures_in_a_row_pause_the_runner(ops):
    inflight(ops, "B4", [LANE + "-a"], ["FAILED batch/B4: preview e2e failed"])
    inflight(ops, "B5", [LANE + "-b"], ["FAILED batch/B5: pull request not merged (x)"])
    out = ops.source("ship-runner.sh", 'finish_batch B4; finish_batch B5').stdout
    assert (ops.sq / "PAUSED").exists() and "PAUSED: two infrastructure failures" in out
    assert (ops.sq / f"{LANE}-a.ship").exists() and (ops.sq / f"{LANE}-b.ship").exists()   # stay queued


@pytest.mark.parametrize("line", [
    "could not open the pull request: pull request create failed: HTTP 502: 502 Bad Gateway (https://api.example/graphql)",
    "Could not GET 'https://repo.example/x.pom'. Received status code 429 from server: Too Many Requests",
])
def test_github_5xx_and_registry_429_are_infrastructure_not_the_lanes_fault(ops, line):
    # 2026-11-25: the PR-create 502 line was not in the failure reason, so the runner blamed the lane whose file path
    # the ship_path line named and queued a useless fix lane.
    inflight(ops, "B6", [LANE], ['{"ship_path": "full", "why": "backend change: tools/x.py"}', line])
    run_finish(ops, "B6")
    assert (ops.sq / f"{LANE}.ship").exists() and list(ops.lq.glob("*-fix-*.brief")) == []


def test_security_pregate_blocking_with_zero_scan_errors_is_not_infra_and_queues_fix_brief(ops):
    summary = 'SECURITY PREGATE SUMMARY: {"passed": false, "scan_errors": 0, "blocking": 2, "new": {"gitleaks": {"CRITICAL": 2}}}'
    for batch, suffix in (("B7", "a"), ("B8", "b")):
        (ops.logs / f"ship-{batch}.log").write_text(summary + "\n")
        inflight(ops, batch, [f"{LANE}-{suffix}"], [f"FAILED batch/{batch}: security gate FAIL"])
    out = ops.source("ship-runner.sh", 'infra=1; finish_batch B7; echo "INFRA_B7=$infra"; finish_batch B8; echo "INFRA_B8=$infra"').stdout
    assert "INFRA_B7=0" in out and "INFRA_B8=0" in out
    assert not (ops.sq / "PAUSED").exists() and "PAUSED:" not in out
    for suffix in ("a", "b"):
        assert (ops.sq / "failed" / f"{LANE}-{suffix}.ship").exists()
    briefs = sorted(ops.lq.glob("*-fix-*.brief"))
    assert len(briefs) == 2
    for brief in briefs:
        text = brief.read_text()
        assert summary in text
        # the footer rule that tells a lane which test values count as secret-shaped (2026-12-01 gitleaks failures)
        assert "quoted value of 10+ characters counts as secret-shaped, including emitter or relay key names" in text


@pytest.mark.parametrize("out_line,log_text", [
    ("FAILED batch/{batch}: security gate FAIL",
     'SECURITY PREGATE SUMMARY: {"passed": false, "scan_errors": 1, "blocking": 0}\n'),
    ("FAILED batch/{batch}: security gate FAIL",
     'SECURITY PREGATE SUMMARY: {"passed": false, "scan_errors": 1, "blocking": 2}\n'),
    ("FAILED batch/{batch}: FAIL (pre-merge security gate timed out)", ""),
])
def test_security_pregate_scan_errors_or_timeout_still_trigger_infra_pause(ops, out_line, log_text):
    for batch, suffix in (("B9", "a"), ("B10", "b")):
        if log_text:
            (ops.logs / f"ship-{batch}.log").write_text(log_text)
        inflight(ops, batch, [f"{LANE}-{suffix}"], [out_line.format(batch=batch)])
    out = ops.source("ship-runner.sh", 'finish_batch B9; finish_batch B10; echo "INFRA=$infra"').stdout
    assert (ops.sq / "PAUSED").exists() and "PAUSED: two infrastructure failures" in out and "INFRA=2" in out
    assert (ops.sq / f"{LANE}-a.ship").exists() and (ops.sq / f"{LANE}-b.ship").exists()
    assert list(ops.lq.glob("*-fix-*.brief")) == []


# ---- b-review: a BLOCK goes back to the author once ----------------------------------------------------------------

def ship_entry(ops, extra=""):
    f = ops.sq / f"{LANE}.ship"
    f.write_text(f"branch=lane/q-{LANE}\nname={LANE}\nreview=pending\n{extra}")
    return f


def decide(ops, verdict_text):
    out = ops.logs / f"review-{LANE}.md"
    out.write_text(verdict_text)
    r = ops.source("b-review.sh", f'review_decide {LANE} "{ops.sq}/{LANE}.ship" lane/q-{LANE} "{out}"')
    assert r.returncode == 0, r.stderr
    return (ops.logs / "ship-runner.log").read_text() if (ops.logs / "ship-runner.log").exists() else ""


def test_review_pass_releases_the_entry(ops):
    f = ship_entry(ops)
    log = decide(ops, "looks fine\nVERDICT: PASS\n")
    text = f.read_text()
    assert "review=pending" not in text and "reviewed=sonnet" in text and "B-REVIEW PASS" in log


def test_first_block_returns_the_review_to_the_author_on_the_same_branch(ops):
    ship_entry(ops, "allow_paths=1\n")
    log = decide(ops, "FooService.java:12 swallows the failure\nVERDICT: BLOCK\n")
    assert not (ops.sq / f"{LANE}.ship").exists() and not list((ops.sq / "held").glob("*"))
    returned = (ops.sq / "returned" / f"{LANE}.ship").read_text()
    assert "review_returned=1" in returned and "review=pending" not in returned
    briefs = list(ops.lq.glob("*-fix-blocked-p1-sample.brief"))
    assert len(briefs) == 1
    text = briefs[0].read_text()
    assert "FooService.java:12 swallows the failure" in text and f"lane/q-{LANE}" in text
    meta = briefs[0].with_suffix(".meta").read_text()
    assert f"base=lane/q-{LANE}" in meta and "review_returned=1" in meta and "pin_claude=1" in meta and "allow_paths=1" in meta
    assert "B-REVIEW RETURNED" in log and "B-REVIEW BLOCK" not in log


def test_second_block_goes_to_held(ops):
    ship_entry(ops, "review_returned=1\n")
    log = decide(ops, "still wrong\nVERDICT: BLOCK\n")
    assert (ops.sq / "held" / f"{LANE}.ship").exists() and not list((ops.sq / "returned").glob("*"))
    assert list(ops.lq.glob("*.brief")) == [] and "B-REVIEW BLOCK" in log


def test_a_neon_block_after_a_sonnet_pass_counts_as_a_block(ops):
    ship_entry(ops)
    decide(ops, "ok\nVERDICT: PASS (Sonnet); BLOCK (Neon)\nmore\n")
    assert (ops.sq / "returned" / f"{LANE}.ship").exists()


def test_a_diff_too_large_to_review_is_held_not_returned(ops):
    ship_entry(ops)
    decide(ops, "VERDICT: BLOCK (diff of 9000 lines is too large for a pre-merge review)\n")
    assert (ops.sq / "held" / f"{LANE}.ship").exists() and list(ops.lq.glob("*.brief")) == []


# ---- status.sh and watch-check.sh show failed/held with ages ---------------------------------------------------------

def age(path, seconds):
    t = time.time() - seconds
    os.utime(path, (t, t))


def test_status_lists_failed_and_held_with_ages(ops):
    for sub, name, secs in (("failed", "f-one", 3 * 3600), ("held", "h-one", 45 * 60), ("held", "h-two", 20)):
        d = ops.sq / sub
        d.mkdir(exist_ok=True)
        (d / f"{name}.ship").write_text("x")
        age(d / f"{name}.ship", secs)
    (ops.lq / "hold").mkdir()
    (ops.lq / "hold" / "lane-h.brief").write_text("x"); age(ops.lq / "hold" / "lane-h.brief", 2 * 86400 + 60)
    (ops.lq / "done" / "w1.brief.FAILED_WORKTREE").write_text("x")
    out = ops.bash(f'bash "{OPS}/status.sh"').stdout
    assert re.search(r"^ship failed 1: f-one \(3h\)$", out, re.M)
    assert re.search(r"^ship held 2: h-one \(45m\), h-two \(\d+s\)$", out, re.M), out
    assert re.search(r"^lane hold 1: lane-h \(2d\)$", out, re.M)
    assert "lane worktree failed 1: w1.brief.FAILED_WORKTREE" in out
    assert "failed 1" in out and "held 2" in out


def test_status_is_quiet_on_an_empty_pipeline(ops):
    out = ops.bash(f'bash "{OPS}/status.sh"').stdout
    assert "ship failed 0" in out and "ship held 0" in out and "today: shipped 0 deploys, failed 0" in out


def test_watch_check_flags_work_that_left_the_pipeline(ops):
    ops.fake("launchctl", "exit 0")
    (ops.sq / "failed" / "f-one.ship").write_text("x")
    (ops.sq / "held" / "h-one.ship").write_text("x")
    (ops.lq / "hold").mkdir(); (ops.lq / "hold" / "l-one.brief").write_text("x")
    (ops.lq / "done" / "w1.brief.FAILED_WORKTREE").write_text("x")
    (ops.logs / "ship-runner.log").write_text("")
    (ops.logs / "lane-runner.log").write_text("")
    out = ops.bash(f'bash "{OPS}/watch-check.sh"', extra_env={"NEXUS_LAUNCHCTL": str(ops.bin / "launchctl")}).stdout
    for needle in ("ACTION failed/f-one.ship", "ACTION held/h-one.ship", "ACTION hold/l-one.brief", "ACTION done/w1.brief.FAILED_WORKTREE"):
        assert needle in out, out


def stale_runner_checkout(ops, idle_s):
    """A runner checkout one tools/delivery file behind origin/main, and an inflight dir idle for idle_s seconds."""
    co = ops.tmp / "no-runner-checkout"
    ops.git_repo(co, {"tools/delivery/lane_harness.py": "a\n", "docs/x.md": "a\n"})
    (co / "tools/delivery/lane_harness.py").write_text("b\n")
    (co / "docs/x.md").write_text("b\n")
    ops.git(co, "add", "-A"); ops.git(co, "commit", "-q", "-m", "main moves")
    ops.git(co, "update-ref", "refs/remotes/origin/main", "HEAD")
    ops.git(co, "checkout", "-q", "--detach", "HEAD~1")
    t = time.time() - idle_s
    os.utime(ops.sq / "inflight", (t, t))
    ops.fake("launchctl", "exit 0")
    (ops.logs / "ship-runner.log").write_text("")
    (ops.logs / "lane-runner.log").write_text("")
    return ops.bash(f'bash "{OPS}/watch-check.sh"', extra_env={"NEXUS_LAUNCHCTL": str(ops.bin / "launchctl")}).stdout


def test_watch_check_alerts_when_the_runner_checkout_is_stale_on_tools_delivery(ops):
    out = stale_runner_checkout(ops, 20 * 60)
    assert "ALERT RUNNER-STALE 1 files" in out, out    # only the tools/delivery file counts, not docs/


def test_watch_check_stays_quiet_on_a_stale_checkout_while_a_batch_ran_recently(ops):
    out = stale_runner_checkout(ops, 5 * 60)
    assert "RUNNER-STALE" not in out, out


def test_watch_check_stays_quiet_on_a_stale_checkout_while_a_batch_is_in_flight(ops):
    (ops.sq / "inflight" / "B7").mkdir(parents=True)
    out = stale_runner_checkout(ops, 20 * 60)
    assert "RUNNER-STALE" not in out, out


# ---- counters / names / migration numbers --------------------------------------------------------------------------

def test_lane_names_and_counters(ops):
    a = ops.bash(f'bash "{OPS}/lanename.sh" 17-some-thing').stdout.strip()
    b = ops.bash(f'bash "{OPS}/lanename.sh" {a}').stdout.strip()
    pat = r"^\d{8}-\d{4}-G(\d+)-D(\d+)-some-thing$"
    ma, mb = re.match(pat, a), re.match(pat, b)
    assert ma and mb and int(mb.group(1)) == int(ma.group(1)) + 1 and int(mb.group(2)) == int(ma.group(2)) + 1
    assert len((ops.state / "counters" / "registry.tsv").read_text().splitlines()) == 2


def test_reserve_migration_numbers_are_above_main_and_stable(ops):
    mig = "ui2/service/src/main/resources/db/migration"
    origin = ops.tmp / "origin.git"
    ops.git(ops.tmp, "init", "-q", "--bare", "-b", "main", str(origin))
    work = ops.git_repo(ops.tmp / "work", {f"{mig}/V7__a.sql": "x\n", f"{mig}/V9__b.sql": "y\n"})
    ops.git(work, "remote", "add", "origin", str(origin)); ops.git(work, "push", "-q", "origin", "main")
    ops.git(ops.codo, "clone", "-q", str(origin), str(ops.codo / "clone"))
    env = {"NEXUS_OPS_REPO": str(ops.codo / "clone")}
    first = ops.bash(f'bash "{OPS}/reserve-migration.sh" lane-a', extra_env=env).stdout.strip()
    again = ops.bash(f'bash "{OPS}/reserve-migration.sh" lane-a', extra_env=env).stdout.strip()
    other = ops.bash(f'bash "{OPS}/reserve-migration.sh" lane-b', extra_env=env).stdout.strip()
    assert (first, again, other) == ("10", "10", "11")


def test_daily_metrics_counts_returned_reviews_and_lane_alerts(ops):
    day = time.strftime("%Y-%m-%d")
    (ops.logs / "ship-runner.log").write_text(f"{day} 10:00:00 B-REVIEW RETURNED x: first block\n{day} 10:01:00 B-REVIEW BLOCK y: held\n")
    (ops.logs / "lane-runner.log").write_text(f"{day} 10:00:00 ALERT HELD z: permission\n")
    out = ops.bash(f'python3 -I "{OPS}/daily-metrics.py" {day}').stdout
    assert "| review_returned | 1 |" in out and "| review_block | 1 |" in out and "| lane_alerts | 1 |" in out


def test_daily_metrics_survives_missing_logs(ops):
    r = ops.bash(f'python3 -I "{OPS}/daily-metrics.py" 2026-01-01')
    assert r.returncode == 0 and "| lane_starts | 0 |" in r.stdout


def test_a_reply_without_a_verdict_is_unavailable_not_a_block(ops):
    # 2026-11-26: "You've hit your 5-hour limit" was read as BLOCK and sent two good lanes back to their authors.
    ship_entry(ops)
    log = decide(ops, "You've hit your 5-hour limit \u00b7 resets 2:20am\n")
    assert (ops.sq / "held" / f"{LANE}.ship").exists() and "B-REVIEW UNAVAILABLE" in log
    assert list(ops.lq.glob("*fix-blocked*.brief")) == [] and not (ops.sq / "returned" / f"{LANE}.ship").exists()


def test_queue_md_is_a_rendered_file_re_rendered_after_a_conflict():
    # project/QUEUE.md is rendered from project/*.json (GOV.ORCH.5); a conflict on it alone must not need a port lane.
    src = (OPS / "ship-runner.sh").read_text()
    gen = re.search(r"^GEN='([^']+)'", src, re.M).group(1)
    assert re.search(gen, "project/QUEUE.md")
    assert not re.search(gen, "project/backlog.json")
    block = src[src.index('if [ "$G" = 1 ]; then'):]
    assert "project_queue.py render" in block[:block.index("\n    fi\n")]


def test_a_named_preview_e2e_failure_is_the_lanes_fault_not_infrastructure():
    # G778 (2026-11-26): a preview e2e that names a failing test cancels the security pregate; that must not count as an
    # infrastructure failure, or two lane failures in a row pause the whole runner.
    src = (OPS / "ship-runner.sh").read_text()
    i = src.index("infra=$((infra + 1))")
    guard = src[src.rindex("if ", 0, i):i]
    assert "PREVIEW E2E FAILED TEST:" in guard and "! grep -q" in guard


# ---- Tier C GUARD: Java test sources are not guarded, main sources and Allowlist.java are --------------------------------

def ship_runner_guard() -> re.Pattern:
    text = (OPS / "ship-runner.sh").read_text(encoding="utf-8")
    return re.compile(re.search(r"^GUARD='([^']+)'", text, re.M).group(1))


def test_guard_ignores_java_test_sources_but_keeps_main_and_allowlist_guarded():
    guard = ship_runner_guard()
    for sub in ("transport", "credential", "failover", "authz", "redaction", "security", "lease", "admission"):
        assert not guard.search(f"ui2/service/src/test/java/com/example/{sub}/SampleTest.java"), sub
        assert guard.search(f"ui2/service/src/main/java/com/example/{sub}/Sample.java"), sub
    assert guard.search("ui2/service/src/test/java/com/example/SomeAllowlist.java")
    assert guard.search("ui2/capability-registry/src/main/java/com/example/GateRegistry.java")
    assert guard.search("deploy/x.yaml") and guard.search("tools/delivery/x.py")


def test_ship_runner_guard_matches_the_harness_manifest():
    import yaml
    manifest = yaml.safe_load((OPS.parent / "checks.yaml").read_text(encoding="utf-8"))
    assert ship_runner_guard().pattern == manifest["guarded_paths"]


# ---- AGY_ONLY mode (PO decision record 2026-11-26) ---------------------------------------------------------------------

def guarded_branch(ops, files):
    """A branch of ops.repo with `files` added on top of main; origin/main points at main."""
    ops.git(ops.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    ops.git(ops.repo, "checkout", "-q", "-b", "lane/q-guard")
    for rel, text in files.items():
        (ops.repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (ops.repo / rel).write_text(text)
    ops.git(ops.repo, "add", "-A"); ops.git(ops.repo, "commit", "-q", "-m", "change")
    ops.git(ops.repo, "checkout", "-q", "main")
    mb = ops.git(ops.repo, "merge-base", "lane/q-guard", "origin/main")
    return mb, ops.git(ops.repo, "diff", "--name-only", mb, "lane/q-guard")


def fake_consult(ops, verdict):
    f = ops.tmp / "consult.py"
    f.write_text("import argparse\np=argparse.ArgumentParser()\nfor a in ('--brief','--output','--model','--effort'): p.add_argument(a)\n"
                 "a=p.parse_args()\nopen('/dev/null').close()\nopen(a.output,'w').write('review text\\n'+%r+'\\n')\n"
                 "open(a.output+'.args','w').write(a.model+' '+a.effort+'\\n'+open(a.brief).read())\n" % verdict)
    return f


def guard_review(ops, verdict, files):
    (ops.lq).mkdir(exist_ok=True)
    (ops.lq / "AGY_ONLY").touch()
    mb, changed = guarded_branch(ops, files)
    entry = ops.sq / f"{LANE}.ship"
    entry.write_text(f"branch=lane/q-guard\nname={LANE}\n")
    consult = fake_consult(ops, verdict)
    (ops.repo / "docs").mkdir(exist_ok=True)
    r = ops.source("ship-runner.sh", f'agy_only_guard_review {LANE} "{entry}" lane/q-guard {mb} "{changed}"; echo "RC=$?"',
                   cwd=ops.repo, extra_env={"NEXUS_CONSULT_ARGON": str(consult)})
    assert r.returncode == 0, r.stderr
    return entry.read_text(), r.stdout


def test_agy_only_neon_pass_releases_a_guarded_path_item(ops):
    text, out = guard_review(ops, "VERDICT: PASS", {"scripts/tool.py": "x = 1\n"})
    assert "RC=0" in out and "allow_paths=1" in text and "approved=agy-neon-xhigh AGY_ONLY exception PO 2026-11-26" in text
    assert not (ops.repo / "docs" / ".agy-only-review").exists()


def test_agy_only_neon_block_or_no_verdict_keeps_the_item_held(ops):
    for verdict in ("VERDICT: BLOCK", "no verdict here"):
        text, out = guard_review(ops, verdict, {"scripts/tool.py": "x = 1\n"})
        assert "RC=1" in out and "allow_paths" not in text
        ops.git(ops.repo, "branch", "-D", "lane/q-guard")


@pytest.mark.parametrize("files", [
    {"ui2/service/src/main/resources/db/migration/V999__x.sql": "select 1;\n"},
    {"deploy/run.sh": "echo\n"},
    {".github/workflows/ci.yml": "a: b\n"},
    {"tools/delivery/ops/lane-runner.sh": "agy_only() { :; }  # AGY_ONLY\n"},
])
def test_agy_only_exceptions_stay_held_even_when_neon_would_pass(ops, files):
    text, out = guard_review(ops, "VERDICT: PASS", files)
    assert "RC=1" in out and "allow_paths" not in text and "stays held for a person" in out
    assert not (ops.repo / "docs" / ".agy-only-review").exists() and not list(ops.repo.glob("**/*.args"))


def test_a_ship_runner_change_without_agy_only_lines_goes_through_the_review(ops):
    text, out = guard_review(ops, "VERDICT: PASS", {"tools/delivery/ops/status.sh": "# comment\n"})
    assert "RC=0" in out and "allow_paths=1" in text


def test_the_ship_loop_asks_for_the_review_only_under_agy_only(ops):
    body = ops.source("ship-runner.sh", 'declare -f agy_only').stdout
    assert 'AGY_ONLY' in body
    src = (OPS / "ship-runner.sh").read_text()
    assert src.count("agy_only_guard_review \"$n\"") == 1 and "&& agy_only" in src


def shipped_batch(ops, batch, files):
    ops.git(ops.repo, "checkout", "-q", "-b", f"batch/{batch}")
    for rel, text in files.items():
        (ops.repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (ops.repo / rel).write_text(text)
    ops.git(ops.repo, "add", "-A"); ops.git(ops.repo, "commit", "-q", "-m", "ship")
    ops.git(ops.repo, "checkout", "-q", "main")
    inflight(ops, batch, [LANE], [f"SHIPPED batch/{batch} 12:00"])


def test_a_shipped_batch_touching_the_ops_scripts_marks_a_self_update(ops):
    shipped_batch(ops, "B1", {"tools/delivery/ops/status.sh": "# new\n"})
    r = ops.source("ship-runner.sh", 'finish_batch B1; echo "SU=$SELF_UPDATE"')
    assert "SU=1" in r.stdout
    shipped_batch(ops, "B2", {"docs/x.md": "x\n"})
    r = ops.source("ship-runner.sh", 'finish_batch B2; echo "SU=$SELF_UPDATE"')
    assert "SU=0" in r.stdout


def test_a_shipped_batch_touching_only_other_delivery_files_marks_a_checkout_update_without_re_exec(ops):
    shipped_batch(ops, "B3", {"tools/delivery/lane_harness.py": "# new\n"})
    r = ops.source("ship-runner.sh", 'finish_batch B3; echo "SU=$SELF_UPDATE"')
    assert "SU=2" in r.stdout
    shipped_batch(ops, "B4", {"requirements-dev.txt": "x\n"})
    r = ops.source("ship-runner.sh", 'finish_batch B4; echo "SU=$SELF_UPDATE"')
    assert "SU=2" in r.stdout
    # an ops change in the same pass keeps the stronger re-exec mark; a later delivery-only batch never downgrades it
    shipped_batch(ops, "B5", {"tools/delivery/ops/status.sh": "# n\n"})
    shipped_batch(ops, "B6", {"tools/delivery/pretest_scope.py": "# n\n"})
    r = ops.source("ship-runner.sh", 'finish_batch B5; finish_batch B6; echo "SU=$SELF_UPDATE"')
    assert "SU=1" in r.stdout


def test_a_delivery_only_self_update_moves_the_checkout_but_does_not_re_execute(ops):
    co = ops.tmp / "runner-checkout"
    ops.git_repo(co, {"tools/delivery/ops/x.sh": "a\n", "tools/delivery/lane_harness.py": "a\n"})
    (co / "tools/delivery/lane_harness.py").write_text("b\n")
    ops.git(co, "add", "-A"); ops.git(co, "commit", "-q", "-m", "main moves")
    ops.git(co, "update-ref", "refs/remotes/origin/main", "HEAD")
    ops.git(co, "checkout", "-q", "--detach", "HEAD~1")
    r = ops.source("ship-runner.sh", f'runner_checkout() {{ echo "{co}"; }}; runner_reexec() {{ echo REEXEC; }}\n'
                                     'SELF_UPDATE=2; self_update_if_idle; echo "SU=$SELF_UPDATE"')
    assert r.returncode == 0, r.stderr
    assert "REEXEC" not in r.stdout and "SU=0" in r.stdout
    assert (co / "tools/delivery/lane_harness.py").read_text() == "b\n"
    for rel in ("tools/delivery", "tools/delivery/ops"):
        os.chmod(co / rel, 0o755)
    for f in (co / "tools").rglob("*"):
        if f.is_file():
            os.chmod(f, 0o644)


def self_update(ops, inflight_dirs):
    co = ops.tmp / "runner-checkout"
    ops.git_repo(co, {"tools/delivery/ops/x.sh": "a\n"})
    ops.git(co, "update-ref", "refs/remotes/origin/main", "HEAD")
    for d in inflight_dirs:
        (ops.sq / "inflight" / d).mkdir(parents=True)
    r = ops.source("ship-runner.sh", f'runner_checkout() {{ echo "{co}"; }}; runner_reexec() {{ echo REEXEC; }}\n'
                                     'SELF_UPDATE=1; self_update_if_idle; echo "SU=$SELF_UPDATE"')
    assert r.returncode == 0, r.stderr
    return co, r.stdout


def test_the_self_update_waits_while_a_batch_is_in_flight(ops):
    co, out = self_update(ops, ["B9"])
    assert "REEXEC" not in out and "SU=1" in out
    assert os.access(co / "tools/delivery/ops/x.sh", os.W_OK)


def test_the_self_update_checks_out_origin_main_read_only_and_re_executes_when_idle(ops):
    co, out = self_update(ops, [])
    assert "REEXEC" in out and "SU=0" in out
    assert not os.access(co / "tools/delivery/ops/x.sh", os.W_OK)
    os.chmod(co / "tools/delivery/ops", 0o755); os.chmod(co / "tools/delivery/ops/x.sh", 0o644)   # let pytest clean up


def lock_tree(co):
    for rel in ("tools/delivery/ops", "tools/delivery"):
        for f in (co / rel).rglob("*"):
            if f.is_file():
                os.chmod(f, 0o444)
    for rel in ("tools/delivery/ops", "tools/delivery"):
        os.chmod(co / rel, 0o555)


def unlock_tree(co):
    for rel in ("tools/delivery", "tools/delivery/ops"):
        os.chmod(co / rel, 0o755)
    for f in (co / "tools").rglob("*"):
        if f.is_file():
            os.chmod(f, 0o644)


def test_the_self_update_unlocks_every_read_only_directory_it_checks_out_and_locks_them_again(ops):
    co = ops.tmp / "runner-checkout"
    ops.git_repo(co, {"tools/delivery/ops/x.sh": "a\n", "tools/delivery/other.py": "a\n"})
    (co / "tools/delivery/other.py").write_text("b\n")
    ops.git(co, "add", "-A"); ops.git(co, "commit", "-q", "-m", "main moves")
    ops.git(co, "update-ref", "refs/remotes/origin/main", "HEAD")
    ops.git(co, "checkout", "-q", "--detach", "HEAD~1")
    lock_tree(co)
    try:
        r = ops.source("ship-runner.sh", f'runner_checkout() {{ echo "{co}"; }}; runner_reexec() {{ echo REEXEC; }}\n'
                                         'SELF_UPDATE=1; self_update_if_idle; echo "SU=$SELF_UPDATE"')
        assert r.returncode == 0, r.stderr
        assert "REEXEC" in r.stdout and "ALERT" not in r.stdout + r.stderr
        assert (co / "tools/delivery/other.py").read_text() == "b\n"
        for rel in ("tools/delivery", "tools/delivery/ops", "tools/delivery/ops/x.sh"):
            assert not os.access(co / rel, os.W_OK), rel
    finally:
        unlock_tree(co)


def test_the_self_update_alert_names_local_edits_and_keeps_them(ops):
    co = ops.tmp / "runner-checkout"
    ops.git_repo(co, {"tools/delivery/ops/x.sh": "a\n", "tools/delivery/other.py": "a\n"})
    (co / "tools/delivery/other.py").write_text("b\n")
    ops.git(co, "add", "-A"); ops.git(co, "commit", "-q", "-m", "main moves")
    ops.git(co, "update-ref", "refs/remotes/origin/main", "HEAD")
    ops.git(co, "checkout", "-q", "--detach", "HEAD~1")
    (co / "tools/delivery/other.py").write_text("local\n")
    r = ops.source("ship-runner.sh", f'runner_checkout() {{ echo "{co}"; }}; runner_reexec() {{ echo REEXEC; }}\n'
                                     'SELF_UPDATE=1; self_update_if_idle; echo "SU=$SELF_UPDATE"')
    out = r.stdout + r.stderr
    assert "REEXEC" not in out and "ALERT" in out and "local edits present" in out
    assert (co / "tools/delivery/other.py").read_text() == "local\n"
    unlock_tree(co)


# ---- b-review.sh under AGY_ONLY ----------------------------------------------------------------------------------------

def review_run(ops, agy_only, agy_reply):
    ops.git(ops.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    ops.git(ops.repo, "checkout", "-q", "-b", f"lane/q-{LANE}")
    (ops.repo / "a.txt").write_text("a\n")
    ops.git(ops.repo, "add", "-A"); ops.git(ops.repo, "commit", "-q", "-m", "change")
    ops.git(ops.repo, "checkout", "-q", "main")
    ship_entry(ops)
    if agy_only:
        (ops.lq / "AGY_ONLY").touch()
    ops.fake("claude", f'echo CLAUDE-CALLED >> "{ops.tmp}/calls"; echo "VERDICT: PASS"')
    ops.fake("agy", f'echo "AGY $*" >> "{ops.tmp}/calls"; ls .review-* >> "{ops.tmp}/calls" 2>&1; echo "{agy_reply}"')
    r = ops.source("b-review.sh", f'review_main {LANE}')
    assert r.returncode == 0, r.stderr
    calls = (ops.tmp / "calls").read_text() if (ops.tmp / "calls").exists() else ""
    return calls


def test_b_review_under_agy_only_uses_neon_xhigh_and_never_claude(ops):
    calls = review_run(ops, True, "VERDICT: PASS")
    assert "CLAUDE-CALLED" not in calls and "--model gemini-4-neon-xhigh --mode plan --print-timeout 1500s" in calls
    assert ".review-" in calls and "reviewed=neon-agy-only" in (ops.sq / f"{LANE}.ship").read_text()
    assert not list(ops.repo.glob(".review-*")) and not list(ops.codo.glob("**/.review-*.diff"))


def test_b_review_under_copilot_only_leaves_entry_pending_without_invoking_reviewers(ops):
    f = ship_entry(ops)
    (ops.lq / "COPILOT_ONLY").touch()
    ops.fake("claude", f'echo claude >> "{ops.tmp}/reviewer-calls"; exit 99')
    ops.fake("agy", f'echo agy >> "{ops.tmp}/reviewer-calls"; exit 99')

    r = ops.source("b-review.sh", f"review_main {LANE}")

    assert r.returncode == 0, r.stderr
    assert f.exists() and "review=pending" in f.read_text()
    assert not (ops.tmp / "reviewer-calls").exists()
    assert "B-REVIEW DEFERRED" in (ops.logs / "ship-runner.log").read_text()


@pytest.mark.parametrize("agy_only,expected_model", [
    (True, "gemini-4-neon-xhigh"),
    (False, "gemini-4-neon-high"),
])
def test_b_review_print_timeout_uses_valid_go_duration(ops, agy_only, expected_model):
    calls = review_run(ops, agy_only, "VERDICT: PASS")
    assert f"--model {expected_model}" in calls
    timeouts = re.findall(r"--print-timeout(?:=|\s+)(\S+)", calls)
    assert timeouts, f"expected --print-timeout in agy invocation: {calls!r}"
    for val in timeouts:
        assert re.fullmatch(r"([0-9]+[smh]|0)", val), f"invalid Go duration for --print-timeout: {val!r}"
        assert val == "1500s"


def test_b_review_without_agy_only_still_uses_claude(ops):
    calls = review_run(ops, False, "VERDICT: PASS")
    assert "CLAUDE-CALLED" in calls and "reviewed=sonnet" in (ops.sq / f"{LANE}.ship").read_text()


def test_b_review_without_a_verdict_holds_at_once_with_an_alert_and_never_sleeps(ops):
    # 2026-12-02 (Fable delivery A.7): one attempt, no 20-minute sleeps; the entry is held for a person immediately.
    calls = review_run(ops, True, "no verdict")
    assert calls.count("AGY ") == 1 and "CLAUDE-CALLED" not in calls
    assert (ops.sq / "held" / f"{LANE}.ship").exists()
    log = (ops.logs / "ship-runner.log").read_text()
    assert "ALERT B-REVIEW UNAVAILABLE" in log


def test_b_review_sonnet_and_second_reviewer_run_concurrently(ops):
    # Each fake reviewer waits for the other's marker: sequential execution would deadlock into the 10 s cap.
    ops.git(ops.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    ops.git(ops.repo, "checkout", "-q", "-b", f"lane/q-{LANE}")
    (ops.repo / "a.txt").write_text("a\n")
    ops.git(ops.repo, "add", "-A"); ops.git(ops.repo, "commit", "-q", "-m", "change")
    ops.git(ops.repo, "checkout", "-q", "main")
    ship_entry(ops)
    meet = (
        'wait_for() { i=0; while [ ! -e "%s/$1" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done; [ -e "%s/$1" ]; }; '
    ) % (ops.tmp, ops.tmp)
    ops.fake("claude", f'{meet} touch "{ops.tmp}/claude-up"; wait_for agy-up && echo "VERDICT: PASS" || echo "no verdict"')
    ops.fake("agy", f'{meet} touch "{ops.tmp}/agy-up"; wait_for claude-up && echo "VERDICT: PASS" || echo "no verdict"')
    r = ops.source("b-review.sh", f"review_main {LANE}")
    assert r.returncode == 0, r.stderr
    assert "reviewed=sonnet" in (ops.sq / f"{LANE}.ship").read_text()


def test_b_review_second_reviewer_block_overrides_a_sonnet_pass(ops):
    ops.git(ops.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    ops.git(ops.repo, "checkout", "-q", "-b", f"lane/q-{LANE}")
    (ops.repo / "a.txt").write_text("a\n")
    ops.git(ops.repo, "add", "-A"); ops.git(ops.repo, "commit", "-q", "-m", "change")
    ops.git(ops.repo, "checkout", "-q", "main")
    ship_entry(ops)
    ops.fake("claude", 'echo "VERDICT: PASS"')
    ops.fake("agy", 'echo "Foo.java:3 swallows the failure"; echo "VERDICT: BLOCK"')
    r = ops.source("b-review.sh", f"review_main {LANE}")
    assert r.returncode == 0, r.stderr
    assert (ops.sq / "returned" / f"{LANE}.ship").exists()
    assert "BLOCK (Neon)" in (ops.logs / f"review-{LANE}.md").read_text()


def test_b_review_second_reviewer_without_verdict_does_not_hold_a_sonnet_pass(ops):
    ops.git(ops.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    ops.git(ops.repo, "checkout", "-q", "-b", f"lane/q-{LANE}")
    (ops.repo / "a.txt").write_text("a\n")
    ops.git(ops.repo, "add", "-A"); ops.git(ops.repo, "commit", "-q", "-m", "change")
    ops.git(ops.repo, "checkout", "-q", "main")
    ship_entry(ops)
    ops.fake("claude", 'echo "VERDICT: PASS"')
    ops.fake("agy", 'echo "quota exhausted"')
    r = ops.source("b-review.sh", f"review_main {LANE}")
    assert r.returncode == 0, r.stderr
    assert "reviewed=sonnet" in (ops.sq / f"{LANE}.ship").read_text()


def test_b_review_block_under_agy_only_queues_a_fix_lane_without_pin_claude(ops):
    review_run(ops, True, "VERDICT: BLOCK")
    meta = next(ops.lq.glob("*fix-blocked*.meta")).read_text()
    assert "review_returned=1" in meta and "pin_claude" not in meta


def test_status_prints_agy_only_on(ops):
    assert "AGY_ONLY" not in ops.bash(f'bash "{OPS}/status.sh"').stdout
    (ops.lq / "AGY_ONLY").touch()
    assert "AGY_ONLY on" in ops.bash(f'bash "{OPS}/status.sh"').stdout


# ---- relative-path guards and inline logs in fix briefs ----------------------------------------------------------------

REL_PATH_GUARD = "Always read/edit files using repo-relative paths inside your current worktree; never call read_file on paths outside it."


def test_review_decide_strips_worktree_paths_and_adds_relative_path_guard(ops):
    ship_entry(ops)
    review_text = (
        "Defects:\n"
        "- [FooService.java](file:///Users/dev/Codo/nexus-q-20261126-1200-G7-D3-p1-sample/ui2/service/src/FooService.java#L12) swallows error\n"
        "- /Users/dev/Codo/nexus-q-20261126-1200-G7-D3-p1-sample/ui2/frontend/src/App.tsx:45 missing check\n"
        '- See ("/tmp/other/nexus-q-999-bar/scripts/helper.py")\n'
        "VERDICT: BLOCK\n"
    )
    decide(ops, review_text)
    brief = next(ops.lq.glob("*-fix-blocked-p1-sample.brief")).read_text()
    assert REL_PATH_GUARD in brief
    assert "the inline review below" in brief
    assert str(ops.logs) not in brief and f"review-{LANE}.md" not in brief
    assert "[FooService.java](ui2/service/src/FooService.java#L12)" in brief
    assert "ui2/frontend/src/App.tsx:45 missing check" in brief
    assert 'See ("scripts/helper.py")' in brief
    assert "nexus-q-" not in brief and "file://" not in brief and "/Users/dev" not in brief


def test_ship_fix_brief_inlines_bounded_logs_strips_worktree_paths_and_adds_guard(ops):
    inflight(
        ops,
        "B7",
        [LANE],
        ["FAILED batch/B7: unit tests did not pass (FAIL file:///Users/dev/Codo/nexus-q-123-foo/ui2/BarTest.java)"],
    )
    pretest_lines = ["FAIL /Users/dev/Codo/nexus-q-123-foo/ui2/service/BarTest.java:10 assertion failed"]
    pretest_lines.extend(f"PASS benign-line-{i:02d}" for i in range(1, 46))
    pretest_lines.append("ERROR: build failed in /Users/dev/Codo/nexus-shiprun/ui2/frontend/src/App.tsx")
    (ops.logs / "pretest-ship-B7.out").write_text("\n".join(pretest_lines) + "\n")

    ship_lines = [f"INFO step-{i:02d}" for i in range(1, 41)]
    ship_lines.append("PREVIEW E2E FAILED TEST: file:///tmp/wt/nexus-q-123-foo/ui2/e2e/login.spec.ts")
    (ops.logs / "ship-B7.log").write_text("\n".join(ship_lines) + "\n")

    run_finish(ops, "B7")
    brief = next(ops.lq.glob("*-fix-*.brief")).read_text()
    assert REL_PATH_GUARD in brief
    assert str(ops.logs) not in brief and "Read the logs" not in brief
    assert "Shipping it failed: FAILED batch/B7: unit tests did not pass (FAIL ui2/BarTest.java)" in brief
    assert "### pretest-ship-B7.out (bounded inline excerpt)" in brief
    assert "FAIL ui2/service/BarTest.java:10 assertion failed" in brief
    assert "ERROR: build failed in ui2/frontend/src/App.tsx" in brief
    assert "benign-line-02" not in brief
    assert "### ship-B7.log (bounded inline excerpt)" in brief
    assert "PREVIEW E2E FAILED TEST: ui2/e2e/login.spec.ts" in brief
    assert "step-02" not in brief
    assert "nexus-q-" not in brief and "nexus-shiprun" not in brief and "file://" not in brief and "/Users/dev" not in brief


# ---- fix brief carries the failing CI test lines -------------------------------------------------------------------
def test_ci_log_filter_filters_strips_and_caps(ops):
    lines = ["integ\tRun tests\t2026-11-28T10:00:00.1234567Z noise line"]
    lines += ["integ\tRun tests\t2026-11-28T10:00:01.0000000Z FooTest > bar() FAILED",
              "integ\tRun tests\t2026-11-28T10:00:01.0000000Z   AssertionFailedError: expected: <1> but was: <2>",
              "integ\tRun tests\t2026-11-28T10:00:01.0000000Z   leaked token=abc",
              "integ\tRun tests\t2026-11-28T10:00:01.0000000Z   Password is x"]
    lines += [f"integ\tRun tests\t2026-11-28T10:00:02.0000000Z Exception line {i}" for i in range(100)]
    (ops.tmp / "ci.log").write_text("\n".join(lines) + "\n")
    r = ops.source("ship-runner.sh", f'ci_log_filter < "{ops.tmp / "ci.log"}"')
    assert r.returncode == 0, r.stderr
    out = r.stdout.splitlines()
    assert "FooTest > bar() FAILED" in out[0]
    assert not any("noise line" in x or "2026-11-28" in x or "integ" in x for x in out)
    assert not any(("token" in x.lower()) or ("password" in x.lower()) for x in out)
    assert len(out) <= 60 and len(r.stdout.encode()) <= 6000


def test_ci_failed_excerpt_unavailable_when_gh_fails(ops):
    why = "pull request checks failed (https://github.com/o/r/pull/42): integration; not merged"
    r = ops.source("ship-runner.sh", f'gh() {{ echo boom >&2; return 1; }}\nci_failed_excerpt "{why}"; echo rc=$?')
    assert "CI log excerpt unavailable: boom" in r.stdout and "rc=0" in r.stdout
    r = ops.source("ship-runner.sh", 'ci_failed_excerpt "something else"; echo rc=$?')
    assert r.stdout.strip() == "rc=0"


def test_ci_failed_excerpt_uses_failed_runs(ops):
    why = "pull request checks failed (https://github.com/o/r/pull/42): integration; not merged"
    stub = ('gh() { case "$1 $2" in "pr checks") echo https://github.com/o/r/actions/runs/777/job/1;; '
            '"run view") printf "j\\ts\\t2026-11-28T10:00:00.0Z X FAILED\\n";; esac; }')
    r = ops.source("ship-runner.sh", f'{stub}\nci_failed_excerpt "{why}"')
    assert "run 777" in r.stdout and "X FAILED" in r.stdout


def test_ci_failed_excerpt_runs_gh_inside_repo(ops, tmp_path):
    why = "pull request checks failed (https://github.com/o/r/pull/42): integration; not merged"
    stub = ('gh() { case "$1 $2" in "pr checks") echo "https://github.com/o/r/actions/runs/777/job/1"; pwd >&2;; '
            '"run view") printf "j\\ts\\t2026-11-28T10:00:00.0Z cwd=%s FAILED\\n" "$(pwd -P)";; esac; }')
    repo = tmp_path.resolve()
    r = ops.source("ship-runner.sh", f'REPO="{repo}"\n{stub}\nci_failed_excerpt "{why}"')
    assert f"cwd={repo}" in r.stdout


def test_sweep_removes_only_old_worktrees_of_lanes_not_running(ops):
    """2026-11-30: finished lanes' worktrees filled the disk; the sweep keeps running and fresh ones."""
    old = time.time() - 3 * 3600
    for name in ("running-lane", "finished-lane", "fresh-lane"):
        d = ops.codo / f"nexus-q-{name}"
        d.mkdir(parents=True)
        (d / "f.txt").write_text("x")
        if name != "fresh-lane":
            os.utime(d, (old, old))
    (ops.lq / "started").mkdir(exist_ok=True)
    (ops.lq / "started" / "running-lane.brief").write_text("x")
    r = ops.source("ship-runner.sh", "sweep_lane_wts")
    assert r.returncode == 0, r.stderr
    assert (ops.codo / "nexus-q-running-lane").exists()
    assert (ops.codo / "nexus-q-fresh-lane").exists()
    assert not (ops.codo / "nexus-q-finished-lane").exists()
    # a second call within 30 minutes does nothing
    d = ops.codo / "nexus-q-later-lane"; d.mkdir(); os.utime(d, (old, old))
    ops.source("ship-runner.sh", "sweep_lane_wts")
    assert d.exists()


# ---- loop speed, PAUSED re-check, transport failures (lane G1646) --------------------------------------------------

def test_a_done_inflight_batch_is_booked_by_one_helper_call_during_a_long_pass(ops):
    inflight(ops, "B7", [LANE], ["SHIPPED batch/B7 12:00"])
    out = ops.source("ship-runner.sh", 'book_every 1').stdout
    assert "SHIPPED batch/B7" in out and (ops.sq / "done" / f"{LANE}.ship").exists()
    assert not (ops.sq / "inflight" / "B7").exists()


def test_paused_created_mid_iteration_prevents_the_start(ops):
    (ops.sq / "PAUSED").write_text("")
    r = ops.source("ship-runner.sh", 'SEL=(); start_blocked batch/B8 && echo BLOCKED')
    assert "BLOCKED" in r.stdout and "PAUSED honoured before start of batch/B8" in r.stdout
    (ops.sq / "PAUSED").unlink()
    assert "BLOCKED" not in ops.source("ship-runner.sh", 'SEL=(); start_blocked batch/B8 && echo BLOCKED').stdout


def test_a_408_push_failure_is_infrastructure_with_no_fix_lane(ops):
    inflight(ops, "B9", [LANE], ["FAILED batch/B9: git push -q --force-with-lease origin x failed: "
                                 "error: RPC failed; HTTP 408 curl 22 / fatal: the remote end hung up unexpectedly"])
    run_finish(ops, "B9")
    assert (ops.sq / f"{LANE}.ship").exists() and list(ops.lq.glob("*-fix-*.brief")) == []
    assert not (ops.sq / "failed" / f"{LANE}.ship").exists()


def test_the_merge_base_cache_answers_without_calling_git(ops):
    a, b = "a" * 40, "b" * 40
    (ops.state / ".mb-cache").mkdir(exist_ok=True)
    (ops.state / ".mb-cache" / f"{a}_{b}").write_text("0\n")
    (ops.state / ".mb-cache" / f"{b}_{a}").write_text("1\n")
    r = ops.source("ship-runner.sh", f'git() {{ echo GIT-CALLED; return 2; }}\n'
                   f'is_ancestor_cached {a} {b} && echo YES; is_ancestor_cached {b} {a} || echo NO')
    assert "YES" in r.stdout and "NO" in r.stdout and "GIT-CALLED" not in r.stdout


# ---- environment or lane after a post-merge e2e failure (PO 2026-12-05) ---------------------------------------------

sys.path.insert(0, str(OPS))
import env_blame  # noqa: E402

SHIP_LOG = "\n".join(['{"merged": "abc1234"}', '{"e2e": "FAIL", "summary": ["4 failed"]}',
                      "E2E FAILED TEST: key-views.spec.ts:57", "E2E FAILED TEST: key-views.spec.ts:80"])


def test_old_images_failing_the_same_tests_is_an_environment_failure():
    rollback = "PREVIEW E2E FAILED TEST: e2e/key-views.spec.ts:57 Compliance shows a card\n" \
               "PREVIEW E2E FAILED TEST: e2e/key-views.spec.ts:80 Policy shows a card\nPREVIEW E2E COUNTS: failed=2 passed=9 flaky=0"
    assert env_blame.classify(SHIP_LOG, rollback) == (True, "ENV_FAILURE 2 shared test(s)")
    rerun = "  ✘  1 [chromium] › e2e/key-views.spec.ts:57:3 › Compliance (3s)\n  ✘  2 [chromium] › e2e/key-views.spec.ts:80:3 › Policy\n" \
            "  ✘  3 [chromium] › e2e/other.spec.ts:9:3 › More\nE2E: FAIL"
    assert env_blame.classify(SHIP_LOG, rerun)[0] is True


@pytest.mark.parametrize("after", [
    "E2E: PASS\n10 passed",                                                     # the old images pass: the lane did it
    "PREVIEW E2E FAILED TEST: e2e/key-views.spec.ts:57 Compliance shows a card",  # only one of the two fails there
    "PREVIEW E2E FAILED TEST: e2e/other.spec.ts:9 Another",                      # a different test
    "",
])
def test_anything_less_than_the_same_failures_stays_the_lanes_blame(after):
    environment, message = env_blame.classify(SHIP_LOG, after)
    assert environment is False and message.startswith("LANE ")


def test_a_failure_that_names_no_test_is_not_classified():
    assert env_blame.classify('{"e2e": "FAIL"}', "PREVIEW E2E FAILED TEST: e2e/a.spec.ts:1 t")[0] is False


def test_env_blame_cli_exit_codes(tmp_path):
    ship, after = tmp_path / "ship.log", tmp_path / "after.out"
    ship.write_text(SHIP_LOG)
    after.write_text("PREVIEW E2E FAILED TEST: e2e/key-views.spec.ts:57 t\nPREVIEW E2E FAILED TEST: e2e/key-views.spec.ts:80 t\n")
    base = [sys.executable, str(OPS / "env_blame.py"), "classify", "--ship-log", str(ship), "--after", str(after)]
    import subprocess
    done = subprocess.run(base, capture_output=True, text=True)
    assert done.returncode == 0 and done.stdout.startswith("ENV_FAILURE")
    after.write_text("E2E: PASS\n")
    assert subprocess.run(base, capture_output=True, text=True).returncode == 1


def test_an_environment_failure_after_the_merge_blames_nobody_and_requeues_the_entry_once(ops):
    inflight(ops, "E1", [LANE], ["ROLLED BACK batch/E1 12:00: e2e FAIL",
                                  "ENV_FAILURE batch/E1: BLAME none: environment (old image fails the same tests)",
                                  "FAILED batch/E1: E2E: FAIL"])
    out = run_finish(ops, "E1")
    assert "BLAME none: environment (old image fails the same tests)" in out
    entry = ops.sq / f"{LANE}.ship"
    assert entry.exists() and "env_requeued=1" in entry.read_text()
    assert list(ops.lq.glob("*-fix-*.brief")) == [] and not (ops.sq / "failed" / f"{LANE}.ship").exists()


def test_a_second_environment_failure_for_the_same_entry_takes_the_normal_blame_path(ops):
    inflight(ops, "E2", [LANE], ["ENV_FAILURE batch/E2: BLAME none: environment (old image fails the same tests)",
                                  "FAILED batch/E2: unit tests did not pass (FAIL FooTest.bar)"], extra="env_requeued=1\n")
    out = run_finish(ops, "E2")
    assert "BLAME none" not in out
    assert (ops.sq / "failed" / f"{LANE}.ship").exists() and len(list(ops.lq.glob("*-fix-*.brief"))) == 1


def test_a_lane_caused_post_merge_failure_is_unchanged(ops):
    inflight(ops, "E3", [LANE], ["ROLLED BACK batch/E3 12:00: e2e FAIL", "FAILED batch/E3: unit tests did not pass (FAIL FooTest.bar)"])
    out = run_finish(ops, "E3")
    assert "BLAME none" not in out
    assert (ops.sq / "failed" / f"{LANE}.ship").exists() and len(list(ops.lq.glob("*-fix-*.brief"))) == 1


def test_two_environment_failures_in_a_row_pause_the_runner(ops):
    for batch, name in (("E4", LANE + "-a"), ("E5", LANE + "-b")):
        inflight(ops, batch, [name], [f"ENV_FAILURE batch/{batch}: BLAME none: environment (old image fails the same tests)",
                                      f"FAILED batch/{batch}: E2E: FAIL"])
    out = ops.source("ship-runner.sh", "finish_batch E4; finish_batch E5").stdout
    assert (ops.sq / "PAUSED").exists() and "PAUSED: two infrastructure failures" in out


def test_shipq3_classifies_before_it_queues_a_revert():
    text = (OPS / "shipq3.sh").read_text()
    classify, revert = text.index('env_blame.py" classify'), text.index("git revert --no-edit")
    assert classify < revert and 'if [ $env_failure = 1 ]; then' in text
    assert "ENV_FAILURE $BR: BLAME none: environment (old image fails the same tests)" in text


def test_owner_paused_survives_pipeline_helpers_and_pipeline_pause_is_removable(ops):
    pause = ops.sq / "PAUSED"
    pause.write_text("owner=po-owner\nreason=main owner hold\nexpiry=9999999999\n")
    out = ops.source("ops_lib.sh", 'remove_pipeline_pause "$OPS_STATE/ship-queue/PAUSED" || echo OWNER_KEEP; cat "$OPS_STATE/ship-queue/PAUSED"').stdout
    assert "OWNER_KEEP" in out and "owner=po-owner" in out

    pause.write_text("")
    out = ops.source("ops_lib.sh", 'pause_pipeline "$OPS_STATE/ship-queue/PAUSED" "INFRA test: registry timeout"; cat "$OPS_STATE/ship-queue/PAUSED"').stdout
    assert "owner=pipeline" in out and "reason=INFRA test: registry timeout" in out and "expiry=" in out
    ops.source("ops_lib.sh", 'remove_pipeline_pause "$OPS_STATE/ship-queue/PAUSED"')
    assert not pause.exists()


def test_image_build_infra_is_failed_not_blamed_or_requeued(ops):
    inflight(ops, "I1", [LANE], ['FAILED batch/I1: runner image unavailable', 'ECONNRESET npm fetch'])
    (ops.logs / "ship-I1.out").write_text("INFRA I1: e2e runner image build failed ECONNRESET npm fetch\nDONE\n")
    out = run_finish(ops, "I1")
    assert (ops.sq / "failed" / f"{LANE}.ship").exists()
    assert not (ops.sq / f"{LANE}.ship").exists()
    assert list(ops.lq.glob("*-fix-*.brief")) == []
    assert (ops.sq / "PAUSED").read_text().startswith("owner=pipeline\n")
    assert "no blame lane, no revert, no requeue" in out


def test_second_auto_revert_of_same_item_is_refused(ops):
    sha = ops.git(ops.repo, "rev-parse", "HEAD")
    r = ops.source("ops_lib.sh", f'item="{LANE}"; auto_revert_allowed "$OPS_REPO" "{sha}" "$item" && echo FIRST; auto_revert_allowed "$OPS_REPO" "{sha}" "$item" || echo REFUSED')
    assert "FIRST" in r.stdout and "REFUSED" in r.stdout


def test_shipq3_routes_all_paused_removal_and_infra_guard():
    text = (OPS / "shipq3.sh").read_text()
    assert "rm -f" not in text or "rm -f \"$RBMARK\"" in text
    assert "ship_infra_reason" in text and "ship_live_service_changed" in text
    assert "pause_pipeline" in text and "auto_revert_allowed" in text
    assert "remove_pipeline_pause" in text


# ---- failure class 43: a lane whose migrations fell below main is renumbered, not failed ---------------------------------
# Temporary git repos only (a bare origin, a clone as the ops repo, one lane worktree); reservations and queues live in the
# OpsEnv temp dirs; no pipeline process is started, stopped or signalled.

MIG = "ui2/service/src/main/resources/db/migration"
MIGTEST = "ui2/service/src/test/java/SampleMigrationTest.java"


def mig_world(ops, lane_files=None, worktree=True):
    """origin main holds V7, V9; the lane (branch lane/q-LANE) adds V10 and V11 (+ a test and a doc naming them); then main
    gets V12 from another lane, so V10 and V11 are below main's top. Returns (clone, lane worktree, env)."""
    origin = ops.tmp / "origin.git"
    ops.git(ops.tmp, "init", "-q", "--bare", "-b", "main", str(origin))
    seed = ops.git_repo(ops.tmp / "seed", {f"{MIG}/V7__a.sql": "a\n", f"{MIG}/V9__b.sql": "b\n"})
    ops.git(seed, "remote", "add", "origin", str(origin)); ops.git(seed, "push", "-q", "origin", "main")
    clone = ops.codo / "clone"
    ops.git(ops.codo, "clone", "-q", str(origin), str(clone))
    wt = ops.codo / f"nexus-q-{LANE}"
    ops.git(clone, "worktree", "add", "-q", "-b", f"lane/q-{LANE}", str(wt), "origin/main")
    files = lane_files if lane_files is not None else {
        f"{MIG}/V10__first.sql": "-- V10 adds first\nCREATE TABLE first(id int);\n",
        f"{MIG}/V11__second.sql": "-- follows V10; see V11__second\nCREATE TABLE second(id int);\n",
        MIGTEST: 'class SampleMigrationTest { String a = "V10"; String b = "V11__second.sql"; String c = "V100"; String d = "V10x"; String e = "xV10"; }\n',
        "docs/note.md": "Migrations V10__first and V11 ship together; V110 is unrelated.\n",
    }
    for rel, text in files.items():
        (wt / rel).parent.mkdir(parents=True, exist_ok=True); (wt / rel).write_text(text)
    ops.git(wt, "add", "-A"); ops.git(wt, "commit", "-q", "-m", "lane work")
    (seed / MIG / "V12__other.sql").write_text("o\n")
    ops.git(seed, "add", "-A"); ops.git(seed, "commit", "-q", "-m", "other lane ships V12"); ops.git(seed, "push", "-q", "origin", "main")
    ops.git(clone, "fetch", "-q", "origin")
    if not worktree:
        ops.git(clone, "worktree", "remove", "--force", str(wt))
    return clone, wt, {"NEXUS_OPS_REPO": str(clone)}


def run_renumber(ops, wt, env, lane=LANE):
    return ops.bash(f'bash "{OPS}/renumber-migrations.sh" "{wt}" "{lane}"', extra_env=env)


def test_renumber_script_moves_a_lane_below_main_above_it_and_rewrites_whole_word_references(ops):
    clone, wt, env = mig_world(ops)
    r = run_renumber(ops, wt, env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "RENUMBER V10 -> V13 " in r.stdout and "RENUMBER V11 -> V14 " in r.stdout
    assert (wt / MIG / "V13__first.sql").is_file() and (wt / MIG / "V14__second.sql").is_file()
    assert not (wt / MIG / "V10__first.sql").exists() and not (wt / MIG / "V11__second.sql").exists()
    assert (wt / MIG / "V13__first.sql").read_text().startswith("-- V13 adds first")
    assert "follows V13; see V14__second" in (wt / MIG / "V14__second.sql").read_text()
    t = (wt / MIGTEST).read_text()
    assert 'a = "V13"' in t and 'b = "V14__second.sql"' in t
    assert 'c = "V100"' in t and 'd = "V10x"' in t and 'e = "xV10"' in t     # only whole words move
    assert (wt / "docs/note.md").read_text() == "Migrations V13__first and V14 ship together; V110 is unrelated.\n"
    assert ops.git(wt, "status", "--porcelain").count("\n") >= 3 and not ops.git(wt, "diff", "--name-only")   # staged, uncommitted
    # the number comes from the reservation file, once per lane migration, and is stable on a second request
    assert [l.split()[:2] for l in (ops.state / "migration-reservations.txt").read_text().splitlines()] == [
        ["13", f"{LANE}-r1"], ["14", f"{LANE}-r2"]]


def test_renumber_script_is_a_no_op_when_every_migration_is_above_main(ops):
    clone, wt, env = mig_world(ops, {f"{MIG}/V20__fresh.sql": "x\n"})
    r = run_renumber(ops, wt, env)
    assert r.returncode == 0 and "NOOP" in r.stdout and "RENUMBER" not in r.stdout
    assert (wt / MIG / "V20__fresh.sql").is_file() and not (ops.state / "migration-reservations.txt").exists()


def test_renumber_script_only_moves_the_migrations_that_fell_below(ops):
    clone, wt, env = mig_world(ops, {f"{MIG}/V10__low.sql": "x\n", f"{MIG}/V20__high.sql": "y\n"})
    r = run_renumber(ops, wt, env)
    assert r.returncode == 0 and "RENUMBER V10 -> V21 " in r.stdout and "V20" not in r.stdout.replace("V20__high", "")
    assert (wt / MIG / "V20__high.sql").is_file() and (wt / MIG / "V21__low.sql").is_file()


def snapshot(ops, wt):
    return ops.git(wt, "status", "--porcelain"), ops.git(wt, "rev-parse", "HEAD"), sorted(p.name for p in (wt / MIG).iterdir())


def test_renumber_script_refuses_an_edited_migration_and_changes_nothing(ops):
    clone, wt, env = mig_world(ops)
    (wt / MIG / "V9__b.sql").write_text("edited\n"); ops.git(wt, "commit", "-qam", "edit V9")
    before = snapshot(ops, wt)
    r = run_renumber(ops, wt, env)
    assert r.returncode == 2 and "REFUSED" in r.stdout and "edited or deleted" in r.stdout
    assert snapshot(ops, wt) == before and not (ops.state / "migration-reservations.txt").exists()


def test_renumber_script_refuses_a_deleted_migration(ops):
    clone, wt, env = mig_world(ops)
    ops.git(wt, "rm", "-q", f"{MIG}/V7__a.sql"); ops.git(wt, "commit", "-qm", "drop V7")
    before = snapshot(ops, wt)
    assert run_renumber(ops, wt, env).returncode == 2 and snapshot(ops, wt) == before


def test_renumber_script_refuses_two_files_with_one_version(ops):
    clone, wt, env = mig_world(ops, {f"{MIG}/V10__one.sql": "1\n", f"{MIG}/V10__two.sql": "2\n"})
    before = snapshot(ops, wt)
    r = run_renumber(ops, wt, env)
    assert r.returncode == 2 and "share version" in r.stdout and snapshot(ops, wt) == before


def test_renumber_script_refuses_a_dirty_worktree(ops):
    clone, wt, env = mig_world(ops)
    (wt / "docs/note.md").write_text("uncommitted\n")
    r = run_renumber(ops, wt, env)
    assert r.returncode == 2 and "uncommitted" in r.stdout and (wt / MIG / "V10__first.sql").exists()


def test_renumber_script_refuses_when_the_reserved_number_is_not_above_main(ops):
    clone, wt, env = mig_world(ops)
    (ops.state / "migration-reservations.txt").write_text(f"5 {LANE}-r1 2026-12-08 10:00:00\n")   # an earlier reservation, stable
    before = snapshot(ops, wt)
    r = run_renumber(ops, wt, env)
    assert r.returncode == 2 and "not above" in r.stdout and snapshot(ops, wt) == before


def fail_line(batch="M1"):
    return [f"FAILED batch/{batch}: new migration version(s) 10 11 not above main's V12 "]


def requeue_world(ops, worktree=True, entry_extra="allow_paths=1\napproved=po\nprio=1\n"):
    clone, wt, env = mig_world(ops, worktree=worktree)
    inflight(ops, "M1", [LANE], fail_line(), extra=entry_extra)
    return clone, wt, env


def test_a_below_main_single_lane_is_renumbered_and_requeued_without_a_repair_lane(ops):
    clone, wt, env = requeue_world(ops)
    r = ops.source("ship-runner.sh", "finish_batch M1", extra_env=env)
    assert r.returncode == 0, r.stderr
    assert "RENUMBER" in r.stdout and "V10 -> V13" in r.stdout
    entry = ops.sq / f"{LANE}.ship"
    assert entry.exists() and not (ops.sq / "failed" / f"{LANE}.ship").exists() and list(ops.lq.glob("*.brief")) == []
    text = entry.read_text()
    assert "renumbered_at=" in text
    # the dry-run duty stays: approvals are dropped so a changed migration is held for the orchestrator again
    assert "allow_paths" not in text and "approved" not in text and f"branch=lane/q-{LANE}" in text
    assert ops.git(clone, "log", "-1", "--format=%s", f"lane/q-{LANE}") == "Renumber migrations above main (failure class 43)"
    body = ops.git(clone, "log", "-1", "--format=%B", f"lane/q-{LANE}")
    assert body.rstrip().endswith("Co-Authored-By: Claude Sonnet 5.5 <noreply" + "@" + "anthropic.com>")
    assert ops.git(clone, "ls-tree", "--name-only", f"lane/q-{LANE}", f"{MIG}/V13__first.sql") == f"{MIG}/V13__first.sql"
    assert ops.git(wt, "status", "--porcelain") == ""
    # the renumbered item is guarded (a db/migration path), so the ship loop holds it unless a person re-approves
    guard = ops.source("ship-runner.sh", f'echo "{MIG}/V13__first.sql" | grep -qE "$GUARD" && echo GUARDED').stdout
    assert "GUARDED" in guard


def test_the_renumber_works_when_the_lane_worktree_is_gone(ops):
    clone, wt, env = requeue_world(ops, worktree=False)
    r = ops.source("ship-runner.sh", "finish_batch M1", extra_env=env)
    assert r.returncode == 0 and "V10 -> V13" in r.stdout, r.stdout + r.stderr
    assert (ops.sq / f"{LANE}.ship").exists() and list(ops.lq.glob("*.brief")) == []
    assert ops.git(clone, "ls-tree", "--name-only", f"lane/q-{LANE}", f"{MIG}/V14__second.sql") == f"{MIG}/V14__second.sql"
    assert not (ops.codo / f"nexus-renumber-{LANE}").exists()


def test_a_second_below_main_failure_of_the_same_lane_takes_the_repair_lane(ops):
    clone, wt, env = requeue_world(ops)
    ops.source("ship-runner.sh", "finish_batch M1", extra_env=env)
    # it comes back with the same failure after the renumber: no endless loop, the repair brief (with the migfix hint) follows
    d = ops.sq / "inflight" / "M2"; d.mkdir()
    (ops.sq / f"{LANE}.ship").rename(d / f"{LANE}.ship")
    (ops.logs / "ship-M2.out").write_text("\n".join(fail_line("M2")) + "\nDONE\n")
    ops.source("ship-runner.sh", "finish_batch M2", extra_env=env)
    assert (ops.sq / "failed" / f"{LANE}.ship").exists()
    assert "migration number clash" in next(ops.lq.glob("*-fix-*.brief")).read_text()


def test_a_refused_renumber_falls_back_to_the_repair_lane(ops):
    clone, wt, env = requeue_world(ops)
    (wt / "docs/note.md").write_text("dirty\n")        # the script refuses a dirty tree
    out = ops.source("ship-runner.sh", "finish_batch M1", extra_env=env).stdout
    assert "RENUMBER" in out and "repair lane instead" in out
    assert (ops.sq / "failed" / f"{LANE}.ship").exists() and len(list(ops.lq.glob("*-fix-*.brief"))) == 1


def test_a_multi_lane_batch_and_other_failures_keep_the_repair_lane(ops):
    clone, wt, env = mig_world(ops)
    entry = ops.sq / f"{LANE}.ship"; entry.write_text(f"branch=lane/q-{LANE}\nname={LANE}\n")
    body = f'ok=("{entry}" other); why="FAILED batch/M3: version(s) 10 not above main\'s V12"; fail_item "{entry}" "{LANE}" M3'
    ops.source("ship-runner.sh", body, extra_env=env)
    assert (ops.sq / "failed" / f"{LANE}.ship").exists() and len(list(ops.lq.glob("*-fix-*.brief"))) == 1
    assert ops.git(clone, "ls-tree", "--name-only", f"lane/q-{LANE}", f"{MIG}/V10__first.sql")     # branch untouched


def stamp_reservation(ops, lines):
    now = time.time()
    rows = [f"{n} {lane} {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now - age_h * 3600))}" for n, lane, age_h in lines]
    (ops.state / "migration-reservations.txt").write_text("\n".join(rows) + "\n")


def watch_migrations(ops, env):
    ops.fake("launchctl", "exit 0")
    (ops.logs / "ship-runner.log").write_text(""); (ops.logs / "lane-runner.log").write_text("")
    return ops.bash(f'bash "{OPS}/watch-check.sh"', extra_env=dict(env, NEXUS_LAUNCHCTL=str(ops.bin / "launchctl"))).stdout


def test_watch_check_alerts_on_a_reservation_main_has_passed_for_an_unshipped_lane(ops):
    clone, wt, env = mig_world(ops)                      # main's top is V12; V7, V9, V12 are on main
    stamp_reservation(ops, [(8, "laneA", 5), (9, "laneB", 5), (10, "laneY", 0.5), (13, "laneN", 5), (11, "laneZ", 24 * 30)])
    out = watch_migrations(ops, env)
    assert "ALERT MIGRATION-OVERTAKEN laneA V8" in out, out
    assert "laneB" not in out          # V9 is on main: shipped
    assert "laneY" not in out          # younger than 2 h
    assert "laneN" not in out          # above main's top
    assert "laneZ" not in out          # abandoned for more than 14 days


def test_watch_check_migration_alert_is_quiet_without_reservations_or_a_checkout(ops):
    clone, wt, env = mig_world(ops)
    assert "MIGRATION-OVERTAKEN" not in watch_migrations(ops, env)                 # no reservation file
    stamp_reservation(ops, [(8, "laneA", 5)])
    assert "MIGRATION-OVERTAKEN" not in watch_migrations(ops, {"NEXUS_OPS_REPO": str(ops.tmp / "no-checkout")})


def test_watch_check_migration_alert_lists_at_most_ten_lanes(ops):
    clone, wt, env = mig_world(ops)                      # numbers 1..6, 8, 10, 11 are below V12 and not on main
    nums = [1, 2, 3, 4, 5, 6, 8, 10, 11]
    stamp_reservation(ops, [(n, f"p{n}", 5) for n in nums] + [(n, f"q{n}", 5) for n in (1, 2, 3)])
    out = watch_migrations(ops, env)
    assert out.count("ALERT MIGRATION-OVERTAKEN") == 11 and "ALERT MIGRATION-OVERTAKEN +2 more" in out


# ---- busy(): a HOST-A test run is not a deploy (G2117) -------------------------------------------------------------
@pytest.mark.parametrize("command,expected", [
    ("ssh -o BatchMode=yes host python3 -I -c 'run(\"bash hosta_deploy.sh\")'", "IDLE"),
    ("/usr/bin/ssh host python3 -I -c 'hosta_deploy.sh'", "IDLE"),
    ("python3 -I -c 'print(\"module_deploy.py\")'", "IDLE"),
    ("/bin/bash /x/tools/delivery/shipq3.sh B1", "BUSY"),
    ("python3 /x/tools/delivery/module_deploy.py ship", "BUSY"),
])
def test_busy_ignores_ssh_and_inline_scripts_but_counts_real_deploys(ops, command, expected):
    stub = ('pgrep() { echo 4242; }\n'          # stubs only: the test never touches a real process
            'ps() { case "$*" in *comm=*) echo bash;; *) printf "%s\\n" "$FAKE_CMD";; esac; }\n'
            'busy && echo BUSY || echo IDLE')
    r = ops.source("ship-runner.sh", stub, extra_env={"FAKE_CMD": command})
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip().splitlines()[-1] == expected


# ---- rendered bookkeeping files: ours = re-render at ship merge (PO 2026-12-18) ------------------------------------


def test_rendered_files_patterns_match_between_ship_runner_and_checks_manifest():
    import yaml
    from tools.delivery import rendered_files as rf

    src = (OPS / "ship-runner.sh").read_text(encoding="utf-8")
    rendered_re = re.compile(re.search(r"^RENDERED='([^']+)'", src, re.M).group(1))
    gen_re = re.compile(re.search(r"^GEN='([^']+)'", src, re.M).group(1))
    manifest = yaml.safe_load((OPS.parent / "checks.yaml").read_text(encoding="utf-8"))
    manifest_gen = re.compile(manifest["generated_paths"])
    manifest_merged = re.compile(manifest["runner_merged_paths"])

    for path in rf.RENDERED_PATHS:
        assert rendered_re.search(path), path
        assert gen_re.search(path), path
        assert manifest_gen.search(path), path
    assert manifest_merged.search("project/archive/backlog_terminal_2026_12c.json")
    assert not rendered_re.search("project/backlog.json")


def _seed_bookkeeping_repo(ops):
    import json
    from tools.delivery import rendered_files as rf

    header = "path,top_level,python_file,tracked,kind,classification,proposed_destination,evidence_kind,references,notes"
    files = {
        "project/backlog.json": json.dumps(
            {
                "schema_version": "1.0",
                "items": [
                    {"id": "base_open", "category": "product", "title": "Base", "status": "planned", "priority": "P2", "target": "", "note": ""}
                ],
            },
            indent=2,
        )
        + "\n",
        "project/archive/backlog_terminal.json": json.dumps({"schema_version": "1.0", "items": []}, indent=2) + "\n",
        "project/roadmap.json": json.dumps(
            {
                "current_build": "NXS-TEST-0001",
                "current_track": "UI2.x",
                "now_next": {"now": {"build": "NXS-TEST-0001", "title": "Base", "status": "in_progress"}},
                "open_decisions": [],
            },
            indent=2,
        )
        + "\n",
        "project/build_history.json": json.dumps(
            {"builds": [{"build": "NXS-TEST-0001", "status": "in_progress", "title": "Base", "summary": "Base.", "docs": {}}]},
            indent=2,
        )
        + "\n",
        "docs/design/BASE_DOC.md": "# Base doc\n\n## Status\n\nFROZEN on 2026-12-01.\n",
        "docs/design/DECISION_RECORD_SUCCESSOR_INDEX.md": "",
        "docs/history/INDEX.md": "",
        "tools/tests/test_base.py": "def test_b(): pass\n",
        "docs/repo_inventory.csv": header + "\n" + rf.INVENTORY_ROW.format(name="test_base.py") + "\n",
    }
    for rel, text in files.items():
        (ops.repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (ops.repo / rel).write_text(text, encoding="utf-8")
    rf.render_all(ops.repo)
    ops.git(ops.repo, "add", "-A")
    ops.git(ops.repo, "commit", "-q", "-m", "seed bookkeeping")
    ops.git(ops.repo, "update-ref", "refs/remotes/origin/main", "HEAD")


def test_merge_selected_lanes_drops_rendered_edits_before_merge_and_rerenders_on_merged_tree(ops):
    import json
    from tools.delivery import rendered_files as rf

    _seed_bookkeeping_repo(ops)
    base_sha = ops.git(ops.repo, "rev-parse", "HEAD")

    def make_lane(slug, item_id, doc_name, test_name):
        ops.git(ops.repo, "checkout", "-q", "-b", f"lane/q-{slug}", base_sha)
        bl = json.loads((ops.repo / "project/backlog.json").read_text(encoding="utf-8"))
        bl["items"].append(
            {"id": item_id, "category": "product", "title": item_id, "status": "planned", "priority": "P2", "target": "", "note": ""}
        )
        (ops.repo / "project/backlog.json").write_text(json.dumps(bl, indent=2) + "\n", encoding="utf-8")
        (ops.repo / f"docs/design/{doc_name}").write_text(f"# {doc_name}\n\n## Status\n\nDRAFT on 2026-12-18.\n", encoding="utf-8")
        (ops.repo / f"tools/tests/{test_name}").write_text("def test_x(): pass\n", encoding="utf-8")
        # Deliberately write conflicting stale/colliding contents in every rendered file on the lane branch:
        (ops.repo / "project/QUEUE.md").write_text(f"# lane {slug} conflicting queue\n", encoding="utf-8")
        (ops.repo / "docs/design/DECISION_RECORD_SUCCESSOR_INDEX.md").write_text(f"# lane {slug} conflicting index\n", encoding="utf-8")
        (ops.repo / "docs/history/INDEX.md").write_text(f"# lane {slug} conflicting history\n", encoding="utf-8")
        (ops.repo / "docs/repo_inventory.csv").write_text(
            (ops.repo / "docs/repo_inventory.csv").read_text(encoding="utf-8") + rf.INVENTORY_ROW.format(name=test_name) + "\n",
            encoding="utf-8",
        )
        ops.git(ops.repo, "add", "-A")
        ops.git(ops.repo, "commit", "-q", "-m", f"work {slug}")
        ops.git(ops.repo, "checkout", "-q", "main")
        e = ops.sq / f"{slug}.ship"
        e.write_text(f"branch=lane/q-{slug}\nname={slug}\n", encoding="utf-8")
        return e

    ea = make_lane("20261218-0800-G1-D1-lane-a", "item_lane_a", "DOC_A.md", "test_lane_a.py")
    eb = make_lane("20261218-0801-G2-D2-lane-b", "item_lane_b", "DOC_B.md", "test_lane_b.py")

    # Advance main with its own item, doc, test and rendered files so every rendered file and backlog.json collide.
    bl = json.loads((ops.repo / "project/backlog.json").read_text(encoding="utf-8"))
    bl["items"].append(
        {"id": "item_main", "category": "product", "title": "Main", "status": "planned", "priority": "P1", "target": "", "note": ""}
    )
    (ops.repo / "project/backlog.json").write_text(json.dumps(bl, indent=2) + "\n", encoding="utf-8")
    (ops.repo / "docs/design/DOC_MAIN.md").write_text("# Main doc\n\n## Status\n\nFROZEN on 2026-12-18.\n", encoding="utf-8")
    (ops.repo / "tools/tests/test_main.py").write_text("def test_m(): pass\n", encoding="utf-8")
    rf.render_all(ops.repo)
    ops.git(ops.repo, "add", "-A")
    ops.git(ops.repo, "commit", "-q", "-m", "main advances")
    ops.git(ops.repo, "update-ref", "refs/remotes/origin/main", "HEAD")

    wt = ops.codo / "nexus-shiprun"
    ops.git(ops.repo, "worktree", "add", "-q", "--detach", str(wt), "origin/main")
    r = ops.source(
        "ship-runner.sh",
        f'cd "{wt}" && body=$(mktemp) && merge_selected_lanes "{ea}" "{eb}"; rm -f "$body"; echo "OK_COUNT=${{#ok[@]}}"; echo "NAMES=${{names[*]}}"',
    )
    assert r.returncode == 0, r.stderr
    assert "OK_COUNT=2" in r.stdout
    assert "NAMES=20261218-0800-G1-D1-lane-a 20261218-0801-G2-D2-lane-b" in r.stdout
    assert "RENDER-OURS 20261218-0800-G1-D1-lane-a (ours = re-render" in r.stdout
    assert "RENDER-OURS 20261218-0801-G2-D2-lane-b (ours = re-render" in r.stdout
    assert "JSON-MERGED" in r.stdout
    assert "RE-RENDERED merged tree (ours = re-render):" in r.stdout
    assert list(ops.lq.glob("*-port-*.brief")) == []
    assert list((ops.sq / "failed").glob("*.ship")) == []

    assert rf.stale_rendered_files(wt) == []
    merged_queue = (wt / "project/QUEUE.md").read_text(encoding="utf-8")
    for item_id in ("base_open", "item_main", "item_lane_a", "item_lane_b"):
        assert item_id in merged_queue, item_id
    merged_succ = (wt / "docs/design/DECISION_RECORD_SUCCESSOR_INDEX.md").read_text(encoding="utf-8")
    for doc_name in ("BASE_DOC.md", "DOC_MAIN.md", "DOC_A.md", "DOC_B.md"):
        assert doc_name in merged_succ, doc_name
    merged_inv = (wt / "docs/repo_inventory.csv").read_text(encoding="utf-8")
    for test_name in ("test_base.py", "test_main.py", "test_lane_a.py", "test_lane_b.py"):
        assert f"tests/{test_name}" in merged_inv, test_name


def test_shipq3_rebase_with_rendered_ours_rebases_across_rendered_and_json_collisions(ops):
    import json
    from tools.delivery import rendered_files as rf

    _seed_bookkeeping_repo(ops)
    base_sha = ops.git(ops.repo, "rev-parse", "HEAD")

    ops.git(ops.repo, "checkout", "-q", "-b", "batch/D1", base_sha)
    bl = json.loads((ops.repo / "project/backlog.json").read_text(encoding="utf-8"))
    bl["items"].append(
        {"id": "batch_item", "category": "product", "title": "Batch", "status": "planned", "priority": "P2", "target": "", "note": ""}
    )
    (ops.repo / "project/backlog.json").write_text(json.dumps(bl, indent=2) + "\n", encoding="utf-8")
    (ops.repo / "tools/tests/test_batch.py").write_text("def test_batch(): pass\n", encoding="utf-8")
    rf.render_all(ops.repo)
    ops.git(ops.repo, "add", "-A")
    ops.git(ops.repo, "commit", "-q", "-m", "Batch D1")

    ops.git(ops.repo, "checkout", "-q", "main")
    bl_main = json.loads((ops.repo / "project/backlog.json").read_text(encoding="utf-8"))
    bl_main["items"].append(
        {"id": "main_item", "category": "product", "title": "Main", "status": "planned", "priority": "P1", "target": "", "note": ""}
    )
    (ops.repo / "project/backlog.json").write_text(json.dumps(bl_main, indent=2) + "\n", encoding="utf-8")
    (ops.repo / "tools/tests/test_other.py").write_text("def test_other(): pass\n", encoding="utf-8")
    (ops.repo / "project/QUEUE.md").write_text(rf.render_project_queue(ops.repo, generated="2099-02-02T00:00:00Z"), encoding="utf-8")
    rf.render_all(ops.repo)
    ops.git(ops.repo, "add", "-A")
    ops.git(ops.repo, "commit", "-q", "-m", "Main moves meanwhile")
    ops.git(ops.repo, "update-ref", "refs/shipq/ship-D1", "HEAD")

    wt = ops.tmp / "pretest-wt"
    ops.git(ops.repo, "worktree", "add", "-q", "--detach", str(wt), "batch/D1")
    r = ops.source("shipq3.sh", f'rebase_with_rendered_ours "{wt}" "refs/shipq/ship-D1" "{ops.repo}" "batch/D1"')
    assert r.returncode == 0, r.stderr
    assert "ours = re-render" in r.stdout
    assert rf.stale_rendered_files(wt) == []
    q = (wt / "project/QUEUE.md").read_text(encoding="utf-8")
    assert "batch_item" in q and "main_item" in q
    inv = (wt / "docs/repo_inventory.csv").read_text(encoding="utf-8")
    assert "tests/test_batch.py" in inv and "tests/test_other.py" in inv


# ---- an approval never covers a failed check (2026-12-26) ------------------------------------------------------------

def refusal(ops, checks, extra):
    report = ops.tmp / "harness-report.json"
    if checks is not None:
        report.write_text(json.dumps({"checks": [{"id": i, "status": s} for i, s in checks]}))
    entry = ops.sq / f"{LANE}.ship"
    entry.write_text(f"branch=lane/q-guard\nname={LANE}\nharness_report={report}\n{extra}")
    r = ops.source("ship-runner.sh", f'release_refusal "{entry}"; echo "RC=$?"')
    assert r.returncode == 0, r.stderr
    return r.stdout


@pytest.mark.parametrize("status", ["fail", "error", "conflict", "agent_infra"])
def test_a_released_item_with_a_bad_check_is_refused(ops, status):
    out = refusal(ops, [("guarded_paths", "held"), ("java_scoped", status)], "harness=HELD\nallow_paths=1\n")
    assert f"harness report has java_scoped={status}" in out and "RC=0" in out


@pytest.mark.parametrize("checks,extra", [
    ([("guarded_paths", "held"), ("java_scoped", "pass")], "harness=HELD\nallow_paths=1\n"),
    ([("harness", "error")], "harness=ERROR\n"),            # the pretest gates it, as before
    ([("main_conflict", "conflict")], "harness=CONFLICT\n"),  # the port path handles it, as before
])
def test_items_without_a_failed_check_keep_their_way(ops, checks, extra):
    assert refusal(ops, checks, extra).strip() == "RC=1"


def test_a_failed_check_or_an_unreadable_report_is_refused(ops):
    assert "RC=0" in refusal(ops, [("java_scoped", "fail")], "harness=ERROR\n")
    (ops.tmp / "harness-report.json").unlink()
    assert "cannot be judged" in refusal(ops, None, "harness=HELD\nallow_paths=1\n")
    assert "cannot be judged" in refusal(ops, None, "harness=FAIL\n")


def test_the_ship_loop_holds_a_released_item_with_a_failed_check_and_says_why(ops):
    guarded_branch(ops, {"scripts/tool.py": "x = 1\n"})
    report = ops.tmp / "harness-report.json"
    report.write_text(json.dumps({"checks": [{"id": "java_scoped", "status": "fail"}]}))
    entry = ops.sq / f"{LANE}.ship"
    entry.write_text(f"branch=lane/q-guard\nname={LANE}\nharness=HELD\nharness_report={report}\nallow_paths=1\n")
    r = ops.source("ship-runner.sh", f'body=$(mktemp); merge_selected_lanes "{entry}"; echo "OK=${{#ok[@]}}"', cwd=ops.repo)
    assert r.returncode == 0, r.stderr
    assert "OK=0" in r.stdout and f"HELD {LANE}: not released, harness report has java_scoped=fail" in r.stdout
    assert (ops.sq / "held" / f"{LANE}.ship").exists() and not entry.exists()


# ---- a preview whose output was cut (2026-12-26, batch D20261226-15) ----------------------------------------------

CUT = "PREVIEW E2E: INFRA output ended after preview_database, exit 255"
NOISE = ["PREVIEW DB SOURCE: golden reason=GOLDEN_CURRENT", "PREVIEW IMAGES: tree=0 service=1 e2e=2",
         "TIMING preview_database 61.2", "PREVIEW STEP: synthetic"]
EXIT = "preview e2e failed; stopped before PR merge"


def ship_reason(ops, batch, log_lines):
    log = ops.logs / f"ship-{batch}.log"
    log.write_text("\n".join(log_lines) + "\n")
    r = ops.source("ops_lib.sh", f'ship_failure_reason "{log}"')
    assert r.returncode == 0, r.stderr
    return r.stdout.splitlines()


def failed_batch(ops, batch, name, log_lines):
    """finish_batch over the entry shipq3.sh writes for this ship log."""
    reason = ship_reason(ops, batch, log_lines)
    inflight(ops, batch, [name], [f"FAILED batch/{batch}: " + "\n".join(reason)])


@pytest.mark.parametrize("log_lines,expected", [
    ([*NOISE, CUT, *NOISE, EXIT, "TIMING preview_total 70.000"], [CUT, EXIT]),
    ([NOISE[0], EXIT, *NOISE], [EXIT]),
    ([NOISE[0], "PREVIEW E2E: FAIL phase=preview_e2e step=synthetic", "TIMING preview_total 1.000", EXIT],
     ["PREVIEW E2E: FAIL phase=preview_e2e step=synthetic", EXIT]),
    (["synthetic first", "synthetic second", "", "TIMING preview_total 1.000"], ["synthetic first", "synthetic second"]),
])
def test_an_informational_line_is_never_the_reason(ops, log_lines, expected):
    assert ship_reason(ops, "R1", log_lines) == expected


def test_shipq3_takes_the_reason_from_the_helper():
    assert 'echo "FAILED $BR: $(ship_failure_reason "$S/$LOG.log")"' in (OPS / "shipq3.sh").read_text()


def test_a_cut_preview_is_infrastructure_requeued_with_no_repair_lane(ops):
    failed_batch(ops, "C1", LANE, [NOISE[0], NOISE[2], CUT, "TIMING preview_total 70.000", EXIT])
    out = run_finish(ops, "C1", "infra=0")
    assert (ops.sq / f"{LANE}.ship").exists() and list(ops.lq.glob("*-fix-*.brief")) == []
    assert not (ops.sq / "PAUSED").exists() and "BLAME" not in out


def test_two_cut_previews_in_a_row_pause_the_runner(ops):
    failed_batch(ops, "C2", LANE + "-a", [CUT, EXIT])
    failed_batch(ops, "C3", LANE + "-b", [CUT, EXIT])
    out = ops.source("ship-runner.sh", 'finish_batch C2; finish_batch C3').stdout
    assert (ops.sq / "PAUSED").exists() and "PAUSED: two infrastructure failures" in out


@pytest.mark.parametrize("log_lines", [
    [NOISE[0], "PREVIEW E2E FAILED TEST: e2e/screens.spec.ts:10 synthetic title", CUT, EXIT],
    [NOISE[0], "PREVIEW E2E: FAIL phase=preview_e2e step=synthetic", "TIMING preview_total 1.000", EXIT],
])
def test_a_failed_test_or_a_fail_verdict_is_still_blamed(ops, log_lines):
    failed_batch(ops, "C4", LANE, log_lines)
    run_finish(ops, "C4")
    assert (ops.sq / "failed" / f"{LANE}.ship").exists() and len(list(ops.lq.glob("*-fix-*.brief"))) == 1


# ---- class 9: nothing starts while the test server cannot be reached ------------------------------------------------

def server_down(ops):
    prelude = ops.test_server()
    (ops.tmp / "server").write_text("down\n")
    return prelude


def untouched(ops):
    """No failed or held record, no fix lane, no PAUSED file."""
    assert not list((ops.sq / "failed").glob("*")) and not list((ops.sq / "held").glob("*"))
    assert list(ops.lq.glob("*.brief")) == [] and not (ops.sq / "PAUSED").exists()


def test_the_reachability_answer_is_kept_for_60_seconds_and_never_names_the_server(ops):
    prelude = ops.test_server()
    body = ('server_reachable && echo A; tick 59; server_reachable && echo B; echo down > "$OPS_TMP/server"\n'
            'server_reachable && echo C; tick 1; server_reachable || echo D; server_reachable fresh || echo E')
    r = ops.source("ops_lib.sh", prelude + body)
    assert r.stdout.split() == ["A", "B", "C", "D", "E"] and len(ops.ssh_calls()) == 3, r.stdout + r.stderr
    assert "test-server.invalid" not in r.stdout + r.stderr


def test_without_a_configured_test_server_there_is_nothing_to_check(ops):
    ops.fake("ssh", "exit 255")
    assert ops.source("ops_lib.sh", "server_reachable && echo UP").stdout.strip() == "UP"


def test_the_test_server_may_be_named_by_the_hosta_file(ops):
    prelude = server_down(ops)
    del ops.env["NEXUS_HOST"]
    (ops.home / ".config" / "nexus").mkdir(parents=True)
    (ops.home / ".config" / "nexus" / "hosta").write_text("test-server.invalid\n")
    r = ops.source("ops_lib.sh", prelude + "server_reachable || echo DOWN")
    assert r.stdout.strip() == "DOWN" and ops.ssh_calls()[0].endswith("test-server.invalid true")


def test_an_outage_writes_one_line_when_it_starts_and_one_when_it_ends(ops):
    prelude = server_down(ops)
    body = ('for i in 1 2 3 4 5; do server_gate ship log; tick 61; done; echo up > "$OPS_TMP/server"\n'
            'server_gate ship log; tick 61; server_gate ship log')
    out = ops.source("ship-runner.sh", prelude + body).stdout.splitlines()
    assert len(out) == 2 and "WAIT test server unreachable since " in out[0]
    assert out[1].split(" ", 2)[2] == out[0].split(" ", 2)[2] + " ended: reachable again"


ITERATION = ('set -u; pipeline_state_tick() { :; }; sweep_lane_wts() { :; }; busy() { return 1; }\n'
             'express_item() { return 1; }; affinity_of() { echo neutral; }\nBATCH0=1; BATCH=1\n')


def test_no_batch_starts_while_the_server_is_down_and_the_item_stays_queued(ops):
    prelude = server_down(ops)
    entry = ops.sq / f"{LANE}.ship"
    entry.write_text(f"branch=lane/q-{LANE}\nname={LANE}\n")
    r = ops.source("ship-runner.sh", prelude + ITERATION + "ship_iteration; ship_iteration; ship_iteration")
    assert r.stdout.count("WAIT test server unreachable since") == 1 and "fetch failed" not in r.stdout, r.stdout + r.stderr
    assert entry.read_text() == f"branch=lane/q-{LANE}\nname={LANE}\nqueued_at={fields_of(entry)['queued_at']}\n"
    assert not list((ops.sq / "inflight").glob("*"))
    untouched(ops)
    (ops.tmp / "server").write_text("up\n")
    out = ops.source("ship-runner.sh", prelude + ITERATION + "tick 61; ship_iteration").stdout
    assert "ended: reachable again" in out and "fetch failed" in out     # it went on to start the batch by itself


def fields_of(path):
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)


def test_a_manual_paused_keeps_its_meaning_and_the_server_is_not_asked(ops):
    prelude = server_down(ops)
    (ops.sq / "PAUSED").write_text("owner=po-owner\n")
    ops.source("ship-runner.sh", prelude + ITERATION + "ship_iteration")
    assert (ops.sq / "PAUSED").read_text() == "owner=po-owner\n" and ops.ssh_calls() == []


LOST = {
    "preview": (["FAILED batch/{b}: PREVIEW E2E: INFRA output ended after preview_database, exit 255"], None),
    "infra-line": (["INFRA batch/{b}: ssh: could not resolve hostname", "FAILED batch/{b}: preview e2e failed"], None),
    "pretest": (["FAILED batch/{b}: unit tests did not pass (FAIL unit tests (FAIL INFRA ))"],
                "FAIL INFRA HOST-A could not run the pretest (carrier=hosta)\nPRETEST-CARRIER carrier=infra duration_s=1\n"),
}


@pytest.mark.parametrize("kind", sorted(LOST))
def test_batches_that_lost_the_server_before_their_merge_stay_queued(ops, kind):
    prelude = server_down(ops)
    lines, pretest = LOST[kind]
    for batch, suffix in (("S1", "a"), ("S2", "b"), ("S3", "c")):
        inflight(ops, batch, [f"{LANE}-{suffix}"], [line.format(b=batch) for line in lines])
        if pretest:
            (ops.logs / f"pretest-ship-{batch}.out").write_text(pretest)
    r = ops.source("ship-runner.sh", prelude + 'infra=0; finish_batch S1; finish_batch S2; finish_batch S3; echo "INFRA=$infra"')
    assert "INFRA=0" in r.stdout and r.stdout.count("WAIT test server unreachable since") == 1, r.stdout + r.stderr
    assert sorted(p.name for p in ops.sq.glob("*.ship")) == [f"{LANE}-{s}.ship" for s in "abc"]
    untouched(ops)


@pytest.mark.parametrize("out_line,ship_log,pretest", [
    ("FAILED batch/{b}: unit tests did not pass (FAIL unit tests (java tests 3 failures 1))", "", "java tests 3 failures 1\n"),
    ("FAILED batch/{b}: preview e2e failed", "PREVIEW E2E FAILED TEST: e2e/screens.spec.ts:10 synthetic title\n", ""),
])
def test_a_named_test_failure_is_still_blamed_while_the_server_is_down(ops, out_line, ship_log, pretest):
    prelude = server_down(ops)
    (ops.logs / "ship-S4.log").write_text(ship_log)
    (ops.logs / "pretest-ship-S4.out").write_text(pretest)
    inflight(ops, "S4", [LANE], [out_line.format(b="S4")])
    ops.source("ship-runner.sh", prelude + "finish_batch S4")
    assert (ops.sq / "failed" / f"{LANE}.ship").exists()


def test_a_merged_batch_is_not_requeued_as_a_lost_server(ops):
    prelude = server_down(ops)
    (ops.logs / "ship-S5.log").write_text('{"merged": "abc1234"}\n')
    inflight(ops, "S5", [LANE], ["FAILED batch/S5: ssh: Connection timed out"])
    r = ops.source("ship-runner.sh", prelude + "ship_lost_server S5 || echo NOT-LOST")
    assert "NOT-LOST" in r.stdout


def test_shipq3_writes_no_pipeline_pause_for_a_server_that_cannot_be_reached():
    text = (OPS / "shipq3.sh").read_text()
    block = text[text.index('elif [ -n "$infra_reason" ]; then'):text.index('elif [ -n "$host_dirty" ]; then')]
    assert block.index("server_reachable fresh") < block.index("pause_pipeline")
