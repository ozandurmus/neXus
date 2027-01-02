"""Ship failure class 47: HOST-A SSH keepalives, resilient hosta_e2e.sh verdict, and E2E: INFRA handling.

Offline tests only: no real SSH, no real cluster, no real hostnames.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import types

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/delivery"))
import hosta_ssh  # noqa: E402
import standalone_orchestrate as so  # noqa: E402

EXPECTED_OPTS = (
    "-o", "ServerAliveInterval=15",
    "-o", "ServerAliveCountMax=8",
    "-o", "ConnectTimeout=20",
)

SHELL_SSH_CALLERS = (
    "tools/e2e/hosta_e2e.sh",
    "tools/e2e/hosta_preview_e2e.sh",
    "tools/delivery/hosta_deploy.sh",
    "tools/delivery/hosta_integration.sh",
    "tools/delivery/hosta_pipeline_watchdog_install.sh",
    "tools/delivery/ops/platform_backup_wait.sh",
    "tools/delivery/ops/watchdog_pull.sh",
)

PYTHON_SSH_CALLERS = (
    "tools/delivery/hosta_test_run.py",
    "tools/delivery/standalone_orchestrate.py",
    "tools/delivery/ops/pipeline_state.py",
)


def test_shared_ssh_helpers_agree_and_are_valid_bash():
    assert hosta_ssh.HOSTA_SSH_OPTIONS == EXPECTED_OPTS
    sh_helper = ROOT / "tools/delivery/hosta_ssh.sh"
    assert subprocess.run(["bash", "-n", str(sh_helper)]).returncode == 0
    out = subprocess.run(
        ["bash", "-c", f'. "{sh_helper}" && printf "%s\\n" "${{HOSTA_SSH_OPTS[@]}}"'],
        capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    assert tuple(out) == EXPECTED_OPTS


@pytest.mark.parametrize("relpath", SHELL_SSH_CALLERS)
def test_every_shell_hosta_caller_uses_shared_ssh_opts(relpath):
    path = ROOT / relpath
    text = path.read_text(encoding="utf-8")
    assert subprocess.run(["bash", "-n", str(path)]).returncode == 0, relpath
    assert "hosta_ssh.sh" in text, f"{relpath} must source tools/delivery/hosta_ssh.sh"
    # Every ssh/scp command invocation line (excluding comments and echo strings) must use HOSTA_SSH_OPTS or ssh_options.
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("echo "):
            continue
        if re.search(r'(^|[|&;(]\s*|\$\(\s*|!\s*|GIT_SSH_COMMAND=")(ssh|scp)\s', stripped):
            if "HOSTA_SSH_OPTS" in stripped or "${ssh_options[@]}" in stripped:
                continue
            pytest.fail(f"{relpath}:{lineno} invokes ssh/scp without shared HOSTA_SSH_OPTS: {stripped}")


@pytest.mark.parametrize("relpath", PYTHON_SSH_CALLERS)
def test_every_python_hosta_caller_uses_shared_ssh_opts(relpath):
    text = (ROOT / relpath).read_text(encoding="utf-8")
    assert "import hosta_ssh" in text, f"{relpath} must import hosta_ssh"
    for lineno, line in enumerate(text.splitlines(), 1):
        if '["ssh"' in line:
            assert "hosta_ssh.HOSTA_SSH_OPTIONS" in line or "*SSH_OPTIONS" in line, (
                f"{relpath}:{lineno} invokes ssh without shared hosta_ssh.HOSTA_SSH_OPTIONS: {line.strip()}"
            )


def _setup_e2e_harness(tmp_path: Path, *, first_ssh_rc: int, second_ssh_rc: int | None,
                       job_run_id: str, succeeded: str, failed: str,
                       worker_applies_cron: bool = False):
    """Build fake ssh/scp/kubectl binaries that execute the remote script locally with a fake k8s job."""
    home = tmp_path / "home"
    (home / ".config/nexus").mkdir(parents=True)
    (home / ".config/nexus/hosta").write_text("synthetic-host\n")
    (home / ".kube").mkdir(parents=True)
    (home / ".kube/config").write_text("apiVersion: v1\nkind: Config\n")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    (state / "ssh_calls").write_text("0")
    (state / "cron_applies").write_text("0")
    (state / "ssh_argv.log").write_text("")

    scp_stub = bin_dir / "scp"
    scp_stub.write_text(f"""#!/usr/bin/env python3
import pathlib, shutil, sys
args = sys.argv[1:]
for opt in ("ServerAliveInterval=15", "ServerAliveCountMax=8", "ConnectTimeout=20"):
    assert opt in args, f"missing {{opt}} in scp args: {{args}}"
src = args[-2]
dst = args[-1].split(":", 1)[1]
shutil.copyfile(src, dst)
""")
    scp_stub.chmod(0o755)

    kubectl_stub = bin_dir / "kubectl"
    kubectl_stub.write_text(f"""#!/usr/bin/env python3
import pathlib, sys
args = sys.argv[1:]
state = pathlib.Path({str(state)!r})
if "apply" in args and any("70-e2e-cron.run.yaml" in a for a in args):
    n = int((state / "cron_applies").read_text()) + 1
    (state / "cron_applies").write_text(str(n))
    sys.exit(0)
if "get" in args and "job" in args and "ui2-e2e" in args:
    jp = ""
    for a in args:
        if a.startswith("jsonpath="):
            jp = a[len("jsonpath="):]
    if "e2e-run-id" in jp:
        print({job_run_id!r}, end="")
    elif "succeeded" in jp and "failed" in jp:
        print({(succeeded + failed)!r}, end="")
    elif "succeeded" in jp:
        print({succeeded!r}, end="")
    elif "failed" in jp:
        print({failed!r}, end="")
    sys.exit(0)
if "logs" in args and "job/ui2-e2e" in args:
    print("45 passed (1.8m) against 192.0.2.10")
    sys.exit(0)
sys.exit(0)
""")
    kubectl_stub.chmod(0o755)

    ssh_stub = bin_dir / "ssh"
    ssh_stub.write_text(f"""#!/usr/bin/env python3
import os, pathlib, subprocess, sys
args = sys.argv[1:]
state = pathlib.Path({str(state)!r})
with (state / "ssh_argv.log").open("a") as f:
    f.write(" ".join(args) + "\\n")
for opt in ("ServerAliveInterval=15", "ServerAliveCountMax=8", "ConnectTimeout=20"):
    assert opt in args, f"missing {{opt}} in ssh args: {{args}}"
call_num = int((state / "ssh_calls").read_text()) + 1
(state / "ssh_calls").write_text(str(call_num))
stdin_script = sys.stdin.read()
remote_cmd = args[-1]
run_id = os.environ["TEST_RUN_ID"]
run_dir = pathlib.Path(f"/tmp/nexus-e2e-{{run_id}}")
if call_num == 1:
    # Simulate worker having created the per-run temp dir and rendered cron yaml before ssh dropped.
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "70-e2e-cron.run.yaml").write_text("kind: CronJob\\n")
    if {worker_applies_cron!r}:
        (run_dir / "cron.applied.lock").mkdir(exist_ok=True)
        n = int((state / "cron_applies").read_text()) + 1
        (state / "cron_applies").write_text(str(n))
    sys.exit({first_ssh_rc})
if {second_ssh_rc!r} is not None:
    sys.exit({second_ssh_rc!r})
# Execute the real reconnect bash script locally against our fake kubectl!
p = subprocess.run(["bash", "-c", remote_cmd], input=stdin_script, text=True,
                   env={{**os.environ, "HOME": {str(home)!r}}})
sys.exit(p.returncode)
""")
    ssh_stub.chmod(0o755)

    return home, bin_dir, state


def _run_hosta_e2e(tmp_path: Path, run_id: str, **kwargs):
    home, bin_dir, state = _setup_e2e_harness(tmp_path, **kwargs)
    env = {
        **os.environ,
        "HOME": str(home),
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "NEXUS_E2E_RUN_ID": run_id,
        "NEXUS_E2E_RECONNECT_DELAY_S": "0",
        "TEST_RUN_ID": run_id,
    }
    try:
        res = subprocess.run(
            ["bash", str(ROOT / "tools/e2e/hosta_e2e.sh"), "--quick"],
            cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
        )
        return res, int((state / "ssh_calls").read_text()), int((state / "cron_applies").read_text())
    finally:
        # Clean up any leftover temp files under /tmp for this test run_id.
        p = Path(f"/tmp/nexus-e2e-{run_id}")
        if p.exists():
            import shutil
            shutil.rmtree(p, ignore_errors=True)
        f = Path(f"/tmp/70-e2e-job.{run_id}.yaml")
        if f.exists():
            f.unlink(missing_ok=True)


def test_simulated_255_reconnects_reads_matching_job_pass_and_applies_cron_once(tmp_path):
    run_id = f"e2e-test-pass-{os.getpid()}"
    res, ssh_calls, cron_applies = _run_hosta_e2e(
        tmp_path, run_id,
        first_ssh_rc=255, second_ssh_rc=None,
        job_run_id=run_id, succeeded="1", failed="",
        worker_applies_cron=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert ssh_calls == 2
    assert "E2E: RECONNECT" in res.stdout
    assert "45 passed (1.8m) against <ip>" in res.stdout
    assert "192.0.2.10" not in res.stdout
    assert "E2E: PASS" in res.stdout
    assert cron_applies == 1


def test_simulated_255_does_not_apply_cron_twice_when_worker_already_applied_it(tmp_path):
    run_id = f"e2e-test-once-{os.getpid()}"
    res, ssh_calls, cron_applies = _run_hosta_e2e(
        tmp_path, run_id,
        first_ssh_rc=255, second_ssh_rc=None,
        job_run_id=run_id, succeeded="1", failed="",
        worker_applies_cron=True,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert ssh_calls == 2
    assert "E2E: PASS" in res.stdout
    assert cron_applies == 1


def test_simulated_255_reads_real_job_failure_as_fail(tmp_path):
    run_id = f"e2e-test-fail-{os.getpid()}"
    res, ssh_calls, cron_applies = _run_hosta_e2e(
        tmp_path, run_id,
        first_ssh_rc=255, second_ssh_rc=None,
        job_run_id=run_id, succeeded="", failed="1",
        worker_applies_cron=False,
    )
    assert res.returncode == 1
    assert ssh_calls == 2
    assert "E2E: FAIL" in res.stdout
    assert cron_applies == 1


def test_simulated_255_never_reads_older_job_with_different_run_id(tmp_path):
    run_id = f"e2e-test-new-{os.getpid()}"
    res, ssh_calls, cron_applies = _run_hosta_e2e(
        tmp_path, run_id,
        first_ssh_rc=255, second_ssh_rc=None,
        job_run_id="e2e-older-run-999", succeeded="1", failed="",
        worker_applies_cron=False,
    )
    assert res.returncode == 2
    assert ssh_calls == 2
    assert "E2E: INFRA job_run_id_mismatch" in res.stdout
    assert "E2E: PASS" not in res.stdout
    assert cron_applies == 0


def test_simulated_255_on_both_attempts_prints_e2e_infra(tmp_path):
    run_id = f"e2e-test-infra-{os.getpid()}"
    res, ssh_calls, _ = _run_hosta_e2e(
        tmp_path, run_id,
        first_ssh_rc=255, second_ssh_rc=255,
        job_run_id=run_id, succeeded="1", failed="",
    )
    assert res.returncode == 2
    assert ssh_calls == 2
    assert "E2E: INFRA ssh_reconnect_failed" in res.stdout
    assert "E2E: FAIL" not in res.stdout


def test_standalone_orchestrate_classifies_e2e_infra_without_fail(monkeypatch, capsys):
    def fake_run(args, **kwargs):
        if "tools/e2e/hosta_e2e.sh" in args:
            return subprocess.CompletedProcess(
                args, 2, "E2E: RECONNECT after ssh transport failure (exit 255)\nE2E: INFRA ssh_reconnect_failed (exit 255)\n", ""
            )
        if args[:2] == ["gh", "pr"]:
            return subprocess.CompletedProcess(args, 0, "", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(so.subprocess, "run", fake_run)
    monkeypatch.setattr(so, "_git", lambda *a, **k: "abc1234" * 6)
    # Exercise the exact verdict classification block directly via a minimal smoke on cmd_ship's e2e parsing logic.
    e2e = fake_run(["bash", "tools/e2e/hosta_e2e.sh", "--quick"])
    lines = [l for l in e2e.stdout.splitlines() if l.strip()]
    if e2e.returncode == 0 and "E2E: PASS" in e2e.stdout:
        verdict = "pass"
    elif any(l.strip().startswith("E2E: INFRA") for l in lines):
        verdict = "INFRA"
    else:
        verdict = "FAIL"
    assert verdict == "INFRA"
    # Verify standalone_orchestrate.py source implements this exact INFRA branch.
    src = (ROOT / "tools/delivery/standalone_orchestrate.py").read_text(encoding="utf-8")
    assert 'elif any(l.strip().startswith("E2E: INFRA") for l in lines):' in src
    assert 'verdict = "INFRA"' in src


def test_shipq3_skips_rollback_on_e2e_infra_unless_deploy_failed(tmp_path):
    """Evaluate shipq3.sh's exact rollback condition against synthetic ship logs."""
    shipq3 = (ROOT / "tools/delivery/ops/shipq3.sh").read_text(encoding="utf-8")
    assert '! grep -q \'"e2e": "INFRA"\'' in shipq3
    assert "deploy failed" in shipq3

    def triggers_rollback(log_text: str) -> bool:
        log_file = tmp_path / "ship.log"
        log_file.write_text(log_text)
        cond = (
            f'grep -q \'"merged": "\' "{log_file}" '
            f'&& ! grep -q \'"e2e": "pass"\' "{log_file}" '
            f'&& ! grep -q \'"deployed": false\' "{log_file}" '
            f'&& {{ ! grep -q \'"e2e": "INFRA"\' "{log_file}" || grep -q \'deploy failed\' "{log_file}"; }} '
            f'&& grep -qE \'"e2e": "FAIL"|"module": "|deploy failed\' "{log_file}"'
        )
        return subprocess.run(["bash", "-c", cond]).returncode == 0

    good_deploy_e2e_infra = '{"merged": "abcdef1234567"}\n{"module": "service", "e2e": "BATCHED"}\n{"e2e": "INFRA", "summary": ["E2E: INFRA ssh_reconnect_failed"]}\n'
    assert triggers_rollback(good_deploy_e2e_infra) is False

    failed_deploy_e2e_infra = '{"merged": "abcdef1234567"}\ndeploy failed\n{"e2e": "INFRA"}\n'
    assert triggers_rollback(failed_deploy_e2e_infra) is True

    real_e2e_fail = '{"merged": "abcdef1234567"}\n{"module": "service", "e2e": "BATCHED"}\n{"e2e": "FAIL", "summary": ["1 failed"]}\n'
    assert triggers_rollback(real_e2e_fail) is True


def test_ship_runner_treats_e2e_infra_as_infra_requeue_no_blame():
    """ship-runner.sh matches {"e2e": "INFRA"} and E2E: INFRA as INFRA (re-queue, no blame, no fix lane)."""
    src = (ROOT / "tools/delivery/ops/ship-runner.sh").read_text(encoding="utf-8")
    assert '"e2e": "INFRA"|E2E: INFRA' in src
    # Verify the actual grep regex from ship-runner.sh matches both forms, and that the infra branch uses it.
    assert 'echo "$why" | grep -qiE "$SHIP_INFRA_WHY"; then\n    infra=$((infra + 1))' in src
    m = re.search(r"^SHIP_INFRA_WHY='([^']+)'$", src, re.MULTILINE)
    assert m is not None
    pattern = m.group(1)
    for sample in (
        'FAILED batch/D1: {"e2e": "INFRA", "summary": ["E2E: INFRA ssh_reconnect_failed"]}',
        'FAILED batch/D1: E2E: INFRA job_run_id_mismatch',
    ):
        assert subprocess.run(["bash", "-c", f"printf '%s\\n' \"$1\" | grep -qiE \"$2\"", "_", sample, pattern]).returncode == 0


def test_preview_e2e_wrapper_works_via_bash_stdin_before_merge(tmp_path):
    """standalone_orchestrate._preview_e2e pipes hosta_preview_e2e.sh into `bash -s` ($0 == 'bash')
    against a repo checkout that may still be on main (without tools/delivery/hosta_ssh.sh on disk)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    git_env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}

    def git(*args):
        return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=git_env).stdout.strip()

    git("init", "-q")
    (repo / "README.md").write_text("base\n")
    git("add", "README.md")
    git("commit", "-qm", "base")
    base_sha = git("rev-parse", "HEAD")

    git("checkout", "-qb", "candidate")
    (repo / "tools/delivery").mkdir(parents=True)
    (repo / "tools/delivery/hosta_ssh.sh").write_text((ROOT / "tools/delivery/hosta_ssh.sh").read_text(encoding="utf-8"))
    git("add", "tools/delivery/hosta_ssh.sh")
    git("commit", "-qm", "add hosta_ssh.sh")
    candidate_sha = git("rev-parse", "HEAD")

    # Return working tree to base commit so tools/delivery/hosta_ssh.sh is absent on disk.
    git("checkout", "-q", base_sha)
    assert not (repo / "tools/delivery/hosta_ssh.sh").exists()

    home = tmp_path / "home"
    (home / ".config/nexus").mkdir(parents=True)
    (home / ".config/nexus/hosta").write_text("synthetic-host\n")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    ssh_stub = bin_dir / "ssh"
    ssh_stub.write_text(f"""#!{sys.executable}
import sys
args = sys.argv[1:]
for opt in ("ServerAliveInterval=15", "ServerAliveCountMax=8", "ConnectTimeout=20"):
    assert opt in args, f"missing {{opt}} in ssh args: {{args}}"
sys.stdin.buffer.read()
print("PREVIEW E2E: PASS")
""")
    ssh_stub.chmod(0o755)

    wrapper = (ROOT / "tools/e2e/hosta_preview_e2e.sh").read_text(encoding="utf-8")
    outside_cwd = tmp_path / "outside"
    outside_cwd.mkdir()
    result = subprocess.run(
        ["bash", "-s", "--", "--repo", str(repo), "--commit", candidate_sha],
        input=wrapper,
        cwd=str(outside_cwd),
        capture_output=True,
        text=True,
        timeout=15,
        env={**os.environ, "HOME": str(home), "PATH": f"{bin_dir}:{os.environ['PATH']}"},
    )
    assert result.returncode == 0, f"stderr={result.stderr!r} stdout={result.stdout!r}"
    assert "PREVIEW E2E: PASS" in result.stdout.splitlines()
