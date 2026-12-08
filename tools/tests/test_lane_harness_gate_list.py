"""G1599, the harness side of the delivery fixes (Fable delivery review 2026-12-02, PO decisions 2026-12-02 01:10):
one gate list shared by the lane harness and the ship pretest (failure class 3), the per-lane semgrep + gitleaks scan on
HOST-A, the +30-day clock run of changed vitest files (class 1), new wall-clock assertions (class 8), the advisory class
17/18 shapes and the changed-screen render (class 11). Throwaway repositories only; nothing reaches a host."""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from tools.delivery import lane_harness as lh
from tools.delivery import pretest_scope
from tools.tests.test_lane_harness import (FAKE_BIN_MODE, mac_carrier_by_default, PRE, REAL_MANIFEST, commit, fake_npx, git, repo, run_harness,  # noqa: F401
                                          statuses, write)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "security"))
import lane_scan_host as scanhost  # noqa: E402

pytestmark = [pytest.mark.runtime_platform, pytest.mark.skipif(shutil.which("git") is None, reason="git is required")]


def step(step_id: str) -> dict:
    return dict(next(s for s in REAL_MANIFEST["steps"] if s["id"] == step_id))


def checks(report: dict) -> dict:
    return {c["id"]: c for c in report["checks"]}


# ---------------------------------------------------------------------------------------------------------------------
# 1. One gate list (class 3): the harness's test steps are the pretest's set, selected by the same function


def test_gate_list_is_scope_for_plus_the_pretest_tooling_checks():
    paths = ["ui2/worker/src/main/java/A.java", "project/backlog.json"]
    gate = pretest_scope.gate_list(paths, ROOT)
    scope = pretest_scope.scope_for(paths, ROOT)
    assert {k: gate[k] for k in scope} == scope
    assert gate["tool_tests"] == list(pretest_scope.PRETEST_TOOL_TESTS)
    assert gate["tool_commands"] == [list(c) for c in pretest_scope.PRETEST_TOOL_COMMANDS]
    assert gate["project_plan_reader"] is True
    assert pretest_scope.gate_list(["ui2/frontend/src/a.ts"], ROOT)["project_plan_reader"] is False


def test_the_cli_prints_the_gate_list_and_fails_closed_on_an_unknown_diff():
    out = subprocess.run([sys.executable, str(ROOT / "tools/delivery/pretest_scope.py"), "--paths-from-stdin"],
                         input="ui2/frontend/src/a.ts\n", capture_output=True, text=True, check=True).stdout
    verdict = json.loads(out)
    assert verdict["scope"] == "scoped" and verdict["frontend"] is True and verdict["tool_tests"]
    out = subprocess.run([sys.executable, str(ROOT / "tools/delivery/pretest_scope.py"), "--repo", str(ROOT), "--base",
                          "no-such-ref-g1599"], capture_output=True, text=True, check=True).stdout
    verdict = json.loads(out)
    assert verdict["scope"] == "full" and verdict["project_plan_reader"] is True


def test_jt_sh_runs_exactly_the_pretest_tooling_checks_the_gate_list_names():
    text = (ROOT / "tools/delivery/ops/jt.sh").read_text(encoding="utf-8")
    line = next(l for l in text.splitlines() if "python3 -m pytest" in l and "test_live_project_governance" in l)
    assert re.findall(r"tools/tests/test_\w+\.py", line) == list(pretest_scope.PRETEST_TOOL_TESTS)
    for script, arg in pretest_scope.PRETEST_TOOL_COMMANDS:
        assert "python3 %s %s" % (script, arg) in line
    assert "ProjectPlanReaderTest" in text


def test_every_pretest_item_has_a_harness_step_that_runs_in_the_quick_and_lane_profiles():
    steps = {s["id"]: s for s in REAL_MANIFEST["steps"]}
    runs_tests = {}
    for s in REAL_MANIFEST["steps"]:
        cmd = " ".join(s.get("cmd") or [])
        for test_file in re.findall(r"tools/tests/test_\w+\.py", cmd):
            if "--ignore=" + test_file not in cmd:
                runs_tests.setdefault(test_file, []).append(s["id"])
    for test_file in pretest_scope.PRETEST_TOOL_TESTS:
        owner = runs_tests.get(test_file) or ["live_tooling_regression"]     # the whole tools/tests run covers the rest
        assert len(owner) == 1, "%s must run in exactly one step, not %s" % (test_file, owner)
    live = " ".join(steps["live_tooling_regression"]["cmd"])
    for test_file in pretest_scope.PRETEST_TOOL_TESTS:
        ran_alone = test_file in runs_tests
        assert ("--ignore=" + test_file in live) == ran_alone, "%s runs twice or not at all" % test_file
    for script, arg in pretest_scope.PRETEST_TOOL_COMMANDS:
        assert any(s.get("cmd", [])[-2:] == [script, arg] for s in REAL_MANIFEST["steps"])
    for step_id in ("java_scoped", "java_project_plan_reader", "frontend_tsc", "frontend_vitest", "project_state_consistency",
                    "project_file_budgets", "build_history_index_current", "project_queue_current", "live_tooling_regression"):
        assert step_id not in lh.QUICK_SKIPPED and "lane" in steps[step_id].get("profiles", ["lane"])
    assert re.search(steps["java_project_plan_reader"]["when"], pretest_scope.PROJECT_PLAN_READER_PREFIX + "x.json")
    # The quick profile's narrower changed-module list is gone: one Java selection only.
    assert "module_tests" not in steps and "module_tests" not in lh.BUILTINS and "module_tests" not in lh.CARRIED
    assert set(lh.QUICK_SKIPPED) == {"frontend_build", "integration"}


SETTINGS = 'rootProject.name = "ui2"\ninclude(\n    "platform-core",\n    "worker-policy",\n    "app",\n    "service",\n    "architecture-tests",\n    "integration-tests",\n)\n'
BUILDS = {"platform-core": "", "worker-policy": 'dependencies { implementation(project(":platform-core")) }\n',
          "app": 'dependencies { implementation(project(":worker-policy")) }\n', "service": "", "architecture-tests": "", "integration-tests": ""}


@pytest.fixture
def gradle_repo(repo, tmp_path):
    """A repository whose own pretest_scope.py and module graph decide the scope, with a recording ui2/gradlew."""
    write(repo, "ui2/settings.gradle.kts", SETTINGS)
    for module, text in BUILDS.items():
        write(repo, "ui2/%s/build.gradle.kts" % module, text)
    write(repo, "tools/delivery/pretest_scope.py", (ROOT / "tools/delivery/pretest_scope.py").read_text(encoding="utf-8"))
    write(repo, "ui2/MODULE_MAP.yaml", (ROOT / "ui2/MODULE_MAP.yaml").read_text(encoding="utf-8"))
    write(repo, "ui2/gradlew", "#!/bin/sh\necho \"$@\" >> \"$(dirname \"$0\")/../gradle-calls.txt\"\nexit 0\n")
    (repo / "ui2/gradlew").chmod(FAKE_BIN_MODE)
    write(repo, ".gitignore", "gradle-calls.txt\n")
    commit(repo, "Gradle base")
    git(repo, "branch", "-f", "main", "HEAD")
    return repo


# A worker class in a module package (ui2/MODULE_MAP.yaml: policy); a class outside every package is shared (full).
WORKER_POLICY_CLASS = "ui2/worker-policy/src/main/java/com/securityexpert/nexus/ui2/worker/policy/W.java"


def test_the_quick_profile_runs_the_pretest_scope_from_pretest_scope_py(gradle_repo, tmp_path):
    write(gradle_repo, WORKER_POLICY_CLASS, "class W {}\n")
    commit(gradle_repo)
    code, report = run_harness(gradle_repo, tmp_path, PRE + [step("java_scoped")], "--profile", "quick", "--jobs", "1")
    assert code == 0 and statuses(report)["java_scoped"] == "pass"
    called = (gradle_repo / "gradle-calls.txt").read_text()
    for task in (":worker-policy:test", ":app:test", ":architecture-tests:test"):     # module, its dependent, always
        assert task in called
    assert ":platform-core:test" not in called and ":integration-tests:test" not in called
    expected = pretest_scope.gate_list([WORKER_POLICY_CLASS], gradle_repo)
    assert report["gate_list"]["gradle_tasks"] == expected["gradle_tasks"]
    assert report["gate_list"]["tool_tests"] == list(pretest_scope.PRETEST_TOOL_TESTS)


def test_dry_run_prints_the_plan_and_runs_nothing(gradle_repo, tmp_path, capsys):
    write(gradle_repo, "project/x.json", "{}\n")
    commit(gradle_repo)
    manifest = tmp_path / "m.yaml"
    import yaml
    data = dict(REAL_MANIFEST)
    manifest.write_text(yaml.safe_dump(data), encoding="utf-8")
    report = tmp_path / "never.json"
    code = lh.main(["--worktree", str(gradle_repo), "--base", "main", "--manifest", str(manifest), "--report", str(report),
                    "--profile", "quick", "--dry-run"])
    plan = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert code == 0 and plan["dry_run"] is True and not report.exists()
    assert not (gradle_repo / "gradle-calls.txt").exists()
    selected = [s["id"] for s in plan["selected"]]
    assert "java_scoped" in selected and "java_project_plan_reader" in selected and "frontend_vitest" in selected
    assert plan["skipped"]["integration"].startswith("not in the pretest test set")
    # project/ is bookkeeping (module independence phase 2 step 1): scoped to the architecture tests, plus the plan reader.
    assert plan["gate_list"]["scope"] == "scoped" and plan["gate_list"]["project_plan_reader"] is True
    assert plan["gate_list"]["gradle_tasks"] == [":architecture-tests:test"]


# ---------------------------------------------------------------------------------------------------------------------
# 2. Class 8: a new wall-clock duration assertion fails the lane; an existing one is not this lane's


@pytest.mark.parametrize("line,found", [
    ("assertTrue(millis < 20000);", True),
    ("assertTrue(System.currentTimeMillis() - start < 5_000L);", True),
    ("assertThat(elapsed).isLessThan(Duration.ofSeconds(2));", True),
    ("expect(performance.now() - t0).toBeLessThan(500);", True),
    ("assert time.monotonic() - started < 5", True),
    ("assertTimeout(Duration.ofSeconds(2), () -> read());", True),
    ("assertThat(tookMs).isAtMost(MAX_LATENCY_MS);", True),
    ("assertTimeout(TestTime.scaled(Duration.ofSeconds(2)), () -> read());", False),   # class 12's scaled bound
    ("assertTrue(CpuTimeGuard.millis(nanos) < 60_000);", False),                       # thread CPU time
    ("assertTrue(result.duration() > 0);", False),                                    # a lower bound never flakes on load
    ("expect(rows).toHaveLength(3);", False),
    ("assertEquals(3, list.size());", False),
])
def test_wall_clock_patterns(line, found):
    assert bool(lh.wall_clock_findings([("ui2/x/src/test/java/FooTest.java", 7, "    " + line)])) is found


def test_an_added_wall_clock_assertion_fails_with_file_and_line_and_an_old_one_does_not(repo, tmp_path):
    rel = "ui2/service/src/test/java/a/ScaleTest.java"
    write(repo, rel, "class ScaleTest {\n  void old() { assertTrue(millis < 20_000); }\n}\n")
    commit(repo, "Old test")
    git(repo, "branch", "-f", "main", "HEAD")
    write(repo, rel, "class ScaleTest {\n  void old() { assertTrue(millis < 20_000); }\n  void other() {}\n}\n")
    commit(repo)
    code, report = run_harness(repo, tmp_path, PRE + [step("wall_clock_asserts")])
    assert code == 0 and statuses(report)["wall_clock_asserts"] == "pass"
    write(repo, rel, "class ScaleTest {\n  void old() { assertTrue(millis < 20_000); }\n  void other() {\n"
                     "    assertTrue(System.nanoTime() - t0 < 1_500_000_000L);\n  }\n}\n")
    commit(repo)
    code, report = run_harness(repo, tmp_path, PRE + [step("wall_clock_asserts")])
    check = checks(report)["wall_clock_asserts"]
    assert code == 10 and check["status"] == "fail" and check["extra"]["findings"] == [rel + ":4"]
    assert "class 8" in check["detail"]


def test_class_17_and_18_shapes_are_advisory(repo, tmp_path):
    write(repo, "ui2/service/src/test/java/a/SchemaTest.java",
          "class SchemaTest {\n  int v = migrations.get(migrations.size() - 1).version();\n"
          "  void routes() { assertEquals(8 + 5 + 1, routes.size()); }\n}\n")
    commit(repo)
    code, report = run_harness(repo, tmp_path, PRE + [step("test_shape_rules")])
    check = checks(report)["test_shape_rules"]
    assert code == 0 and check["status"] == "warn"
    assert check["extra"]["latest_migration"] == ["ui2/service/src/test/java/a/SchemaTest.java:2"]
    assert check["extra"]["registry_counts"] == ["ui2/service/src/test/java/a/SchemaTest.java:3"]


# ---------------------------------------------------------------------------------------------------------------------
# 3. Per-lane semgrep + gitleaks on HOST-A: harness mapping, the Mac-side streamer, the host driver

SCAN_STUB = "import json, sys\nprint('banner')\nprint(json.dumps(%s))\nsys.exit(%d)\n"


def scan_run(repo, tmp_path, answer: dict, exit_code: int) -> tuple:
    stub = tmp_path / "scan_stub.py"
    stub.write_text(SCAN_STUB % (repr(answer), exit_code), encoding="utf-8")
    return run_harness(repo, tmp_path, PRE + [step("security_diff_scan")],
                       security_scan_cmd=["{python}", str(stub), "{merge_base}", "{head}"])


@pytest.mark.parametrize("answer,exit_code,status,code", [
    ({"status": "PASS", "files": 1, "counts": {"blocking": 0}}, 0, "pass", 0),
    ({"status": "FAIL", "findings": [{"tool": "gitleaks", "rule": "generic-api-key", "location": "app/a.txt:1",
                                      "severity": "HIGH"}]}, 1, "fail", 10),
    ({"status": "UNAVAILABLE", "reason": "HOST-A not reachable over ssh"}, 3, "warn", 0),
    ({"status": "NOT_CONFIGURED", "reason": "no lane scan driver on the host"}, 3, "warn", 0),
    ({"status": "ERROR", "reason": "semgrep failed"}, 2, "error", 50),
    ({"status": "PASS"}, 1, "error", 50),                     # a verdict that contradicts its exit code is no verdict
])
def test_security_diff_scan_maps_the_host_verdict(repo, tmp_path, answer, exit_code, status, code):
    write(repo, "app/a.txt", "two\n")
    commit(repo)
    got, report = scan_run(repo, tmp_path, answer, exit_code)
    check = checks(report)["security_diff_scan"]
    assert (got, check["status"]) == (code, status)
    if status == "fail":
        assert "app/a.txt:1 generic-api-key (gitleaks)" in check["detail"] and "value withheld" in check["detail"]


def test_the_manifest_runs_the_scan_on_host_a_beside_the_heavy_groups():
    s = step("security_diff_scan")
    assert s["group"] == "security" and "security" in lh.WAITING_GROUPS and "profiles" not in s   # lane, so quick too
    assert REAL_MANIFEST["security_scan_cmd"][:2] == ["bash", "tools/security/lane_diff_scan.sh"]
    assert REAL_MANIFEST["security_scan_cmd"] == lh.SECURITY_SCAN_CMD


FAKE_SSH = """#!/bin/bash
# fake ssh: drops the options and the host, runs the remote command text here
while [ "$1" = -o ]; do shift 2; done
shift
printf '%s\\n' "$@" > "$SSH_LOG.cmd"
[ -n "${FAKE_SSH_EXIT:-}" ] && { cat >/dev/null; exit "$FAKE_SSH_EXIT"; }
exec bash -c "$1"
"""
FAKE_DRIVER = """import json, sys, tarfile
names = sorted(m.name for m in tarfile.open(fileobj=sys.stdin.buffer, mode="r|") if m.isfile())
open(sys.argv[sys.argv.index("--config") + 1] + ".members", "w").write("\\n".join(names))
print(json.dumps({"status": "FAIL", "files": len(names), "findings": [{"tool": "semgrep", "rule": "r1",
      "location": "app/b.txt:2", "severity": "HIGH"}]}))
sys.exit(1)
"""


@pytest.fixture
def streamer(repo, tmp_path, monkeypatch):
    write(repo, ".gitleaks.toml", "title = 't'\n")
    write(repo, "security/baseline.yaml", '{"accepted": []}\n')
    write(repo, "app/gone.txt", "x\n")
    commit(repo, "Scan base")
    git(repo, "branch", "-f", "main", "HEAD")
    write(repo, "app/b.txt", "new\n")
    write(repo, "app/a.txt", "changed\n")
    (repo / "app/gone.txt").unlink()
    commit(repo)
    ssh = tmp_path / "ssh"
    ssh.write_text(FAKE_SSH, encoding="utf-8")
    ssh.chmod(FAKE_BIN_MODE)
    driver = tmp_path / "driver.py"
    driver.write_text(FAKE_DRIVER, encoding="utf-8")
    home = tmp_path / "home"
    (home / ".config/nexus").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("NEXUS_HOST", "hosta-test")
    monkeypatch.setenv("NEXUS_LANE_SCAN_SSH", str(ssh))
    monkeypatch.setenv("NEXUS_LANE_SCAN_DRIVER", str(driver))
    monkeypatch.setenv("SSH_LOG", str(tmp_path / "ssh"))

    def run(*extra_env):
        env = dict(os.environ, **dict(extra_env))
        result = subprocess.run(["bash", str(ROOT / "tools/security/lane_diff_scan.sh"), "--repo", str(repo), "--base",
                                 git(repo, "rev-parse", "main"), "--commit", git(repo, "rev-parse", "HEAD")],
                                capture_output=True, text=True, env=env, timeout=60)
        return result.returncode, json.loads(result.stdout.strip().splitlines()[-1])

    return {"run": run, "home": home}


def test_the_streamer_sends_only_the_changed_files_and_the_gate_configuration(streamer):
    code, verdict = streamer["run"]()
    assert code == 1 and verdict["status"] == "FAIL" and verdict["findings"][0]["location"] == "app/b.txt:2"
    members = (streamer["home"] / ".config/nexus/security.json.members").read_text().splitlines()
    assert members == [".gitleaks.toml", "app/a.txt", "app/b.txt", "security/baseline.yaml"]   # never the deleted file


def test_the_streamer_reports_an_unreachable_host_and_a_host_without_the_driver(streamer, tmp_path):
    code, verdict = streamer["run"](("FAKE_SSH_EXIT", "255"))
    assert (code, verdict["status"]) == (3, "UNAVAILABLE")
    code, verdict = streamer["run"](("NEXUS_LANE_SCAN_DRIVER", str(tmp_path / "absent.py")))
    assert (code, verdict["status"]) == (3, "NOT_CONFIGURED")
    code, verdict = streamer["run"](("FAKE_SSH_EXIT", "7"))
    assert (code, verdict["status"]) == (2, "ERROR")


def test_the_host_driver_runs_the_deploy_gates_semgrep_packs_and_gitleaks_mode():
    gate = (ROOT / "tools/security/security_scan.sh").read_text(encoding="utf-8")
    semgrep_cmd = gate[gate.index("run semgrep semgrep scan"):gate.index(";;", gate.index("run semgrep semgrep scan"))]
    assert re.findall(r"--config /rules/([\w-]+)\.yaml", semgrep_cmd) == list(scanhost.RULE_PACKS)
    for flag in ("--metrics=off", "--disable-version-check", "--json"):
        assert flag in semgrep_cmd and flag in scanhost.semgrep_argv()
    assert scanhost.semgrep_argv()[-1] == "." and scanhost.semgrep_argv()[:2] == ["semgrep", "scan"]
    gitleaks_cmd = gate[gate.index("  gitleaks)"):gate.index(";;", gate.index("  gitleaks)"))]
    assert "gitleaks dir --redact=100 --report-format=json" in gitleaks_cmd
    assert scanhost.gitleaks_argv()[:4] == ["gitleaks", "dir", "--redact=100", "--report-format=json"]
    import security_host
    assert tuple(security_host.RULE_PACKS) == scanhost.RULE_PACKS


def config() -> dict:
    digest = "@sha256:" + "a" * 64
    return {"node_name": "node-test", "proxy_ip": "192.0.2.10", "proxy_port": 3128, "registry_ip": "192.0.2.11",
            "service_ip": "192.0.2.12", "images": {t: "registry.kube-system.svc.cluster.local/%s%s" % (t, digest)
                                                    for t in ("semgrep", "gitleaks", "trivy", "zap")}}


def test_the_scan_pod_is_hardened_like_the_gate_job():
    pod = scanhost.pod_manifest(config(), "lane-scan-0123456789ab")
    spec = pod["spec"]
    assert spec["automountServiceAccountToken"] is False and spec["securityContext"]["runAsNonRoot"] is True
    assert spec["dnsPolicy"] == "None" and spec["activeDeadlineSeconds"] == scanhost.DEADLINE_S
    assert [c["image"] for c in spec["containers"]] == [config()["images"]["semgrep"], config()["images"]["gitleaks"]]
    for c in spec["containers"]:
        assert c["securityContext"]["readOnlyRootFilesystem"] is True and c["securityContext"]["capabilities"]["drop"] == ["ALL"]
        assert {m["name"] for m in c["volumeMounts"]} == {"work", "tmp", "cache"}
    assert pod["metadata"]["namespace"] == "ui2-security" and pod["metadata"]["labels"][scanhost.POD_LABEL] == "1"


def gitleaks_row(path: str, line: int, value: str) -> dict:
    return {"RuleID": "generic-api-key", "File": path, "StartLine": line, "Secret": value, "Match": "key=" + value,
            "Commit": ""}


def semgrep_report(*rows) -> dict:
    return {"errors": [], "results": [{"check_id": rule, "path": path, "start": {"line": line},
                                       "extra": {"severity": severity, "message": "m", "lines": "code"}}
                                      for rule, path, line, severity in rows]}


def test_projection_blocks_unaccepted_high_and_never_carries_the_value():
    value = "".join(("sk", "-", "x" * 6, "9" * 12))          # secret-shaped, built at runtime
    accepted = [{"tool": "gitleaks", "rule": "generic-api-key", "location": "ui2/accepted/Fixture.java"}]
    findings, counts = scanhost.project(
        semgrep_report(("java.lang.security.bad", "ui2/a/A.java", 12, "ERROR"), ("style.only", "ui2/a/A.java", 3, "WARNING")),
        [gitleaks_row("ui2/b/B.java", 4, value), gitleaks_row("ui2/accepted/Fixture.java", 9, value)], accepted)
    assert findings == [{"tool": "semgrep", "rule": "java.lang.security.bad", "location": "ui2/a/A.java:12", "severity": "HIGH"},
                        {"tool": "gitleaks", "rule": "generic-api-key", "location": "ui2/b/B.java:4", "severity": "HIGH"}]
    assert counts == {"semgrep": 2, "gitleaks": 2, "blocking": 2}
    assert value not in json.dumps(findings)


class FakeKube:
    def __init__(self, semgrep: dict, leaks: list, fail_on: str = ""):
        self.calls, self.semgrep, self.leaks, self.fail_on = [], semgrep, leaks, fail_on

    def __call__(self, *args, data=None, timeout=600):
        self.calls.append(args)
        out, rc = b"", 0
        joined = " ".join(args)
        if self.fail_on and self.fail_on in joined:
            rc = 1
        elif args[0] == "exec" and "semgrep" in args and "scan" in args:
            out = json.dumps(self.semgrep).encode()
        elif args[0] == "exec" and "gitleaks" in args and "dir" in args:
            out = json.dumps(self.leaks).encode()
        return subprocess.CompletedProcess(args, rc, out, b"")


def lane_tar(files: dict) -> io.BytesIO:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    buffer.seek(0)
    return buffer


@pytest.fixture
def host_files(tmp_path):
    cfg = tmp_path / "security.json"
    cfg.write_text(json.dumps(config()), encoding="utf-8")
    rules = tmp_path / "rules"
    rules.mkdir()
    for pack in scanhost.RULE_PACKS:
        (rules / (pack + ".yaml")).write_text("rules: []\n", encoding="utf-8")
    return cfg, rules


def test_host_run_passes_fails_and_always_deletes_its_pod(host_files):
    cfg, rules = host_files
    kube = FakeKube(semgrep_report(), [])
    code, verdict = scanhost.run(cfg, rules, lane_tar({"app/a.txt": "x\n"}), kube)
    assert (code, verdict["status"], verdict["files"]) == (0, "PASS", 1)
    created = next(c for c in kube.calls if c[0] == "apply")
    name = next(c for c in kube.calls if c[0] == "wait")[2].split("/", 1)[1]
    assert created and kube.calls[-1][:3] == ("delete", "pod", name)
    kube = FakeKube(semgrep_report(), [gitleaks_row("app/a.txt", 1, "redacted")])
    code, verdict = scanhost.run(cfg, rules, lane_tar({"app/a.txt": "x\n"}), kube)
    assert (code, verdict["status"]) == (1, "FAIL") and verdict["findings"][0]["location"] == "app/a.txt:1"
    kube = FakeKube(semgrep_report(), [], fail_on="semgrep scan")
    code, verdict = scanhost.run(cfg, rules, lane_tar({"app/a.txt": "x\n"}), kube)
    assert (code, verdict["status"]) == (2, "ERROR") and kube.calls[-1][:2] == ("delete", "pod")


def test_host_run_honours_the_lane_trees_baseline_and_reports_missing_configuration(host_files, tmp_path):
    cfg, rules = host_files
    baseline = {"accepted": [{"tool": "gitleaks", "rule": "generic-api-key", "location": "app/a.txt", "reason": "synthetic",
                              "owner": "PO", "review_date": "2999-12-31"}]}
    kube = FakeKube(semgrep_report(), [gitleaks_row("app/a.txt", 1, "redacted")])
    code, verdict = scanhost.run(cfg, rules, lane_tar({"app/a.txt": "x\n", "security/baseline.yaml": json.dumps(baseline)}),
                                 kube)
    assert (code, verdict["status"]) == (0, "PASS")
    code, verdict = scanhost.run(tmp_path / "absent.json", rules, lane_tar({"a": "b"}), kube)
    assert (code, verdict["status"]) == (3, "NOT_CONFIGURED")


# ---------------------------------------------------------------------------------------------------------------------
# 4. Class 1: changed vitest files again with the clock +30 days

FAKE_VITEST = r"""
out=""; for a in "$@"; do case "$a" in --outputFile=*) out="${a#--outputFile=}";; esac; done
[ -n "$out" ] || exit 9
if [ -n "${NEXUS_TEST_CLOCK_SHIFT_DAYS:-}" ]; then second=failed; else second=passed; fi
[ "${FAKE_BOMB:-1}" = 1 ] || second=passed
printf '{"testResults":[{"name":"%s/tests/a.test.ts","assertionResults":[{"fullName":"a > stable","status":"passed"},{"fullName":"a > last 7 days","status":"%s"}]}]}' "$PWD" "$second" > "$out"
exit 0
"""


@pytest.fixture
def vitest_repo(repo, tmp_path, monkeypatch):
    write(repo, "ui2/frontend/package.json", "{}\n")
    write(repo, "ui2/frontend/node_modules/.keep", "")
    write(repo, ".gitignore", "node_modules/\n")
    commit(repo, "Frontend base")
    git(repo, "branch", "-f", "main", "HEAD")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_npx(bin_dir, FAKE_VITEST)
    monkeypatch.setenv("PATH", "%s%s%s" % (bin_dir, os.pathsep, os.environ["PATH"]))
    return repo


def test_time_shift_fails_a_test_that_passes_today_and_fails_shifted(vitest_repo, tmp_path):
    write(vitest_repo, "ui2/frontend/tests/a.test.ts", "it('x', () => {});\n")
    commit(vitest_repo)
    code, report = run_harness(vitest_repo, tmp_path, PRE + [step("time_shift")])
    check = checks(report)["time_shift"]
    assert code == 10 and check["status"] == "fail" and check["extra"]["failed"] == ["tests/a.test.ts > a > last 7 days"]
    assert "+30 days" in check["detail"] and check["extra"]["files"] == ["tests/a.test.ts"]


def test_time_shift_passes_time_safe_tests_and_skips_lanes_without_a_test_file(vitest_repo, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_BOMB", "0")
    write(vitest_repo, "ui2/frontend/tests/a.test.ts", "it('x', () => {});\n")
    commit(vitest_repo)
    code, report = run_harness(vitest_repo, tmp_path, PRE + [step("time_shift")])
    assert code == 0 and statuses(report)["time_shift"] == "pass"
    write(vitest_repo, "ui2/frontend/src/a.ts", "export const a = 1;\n")
    git(vitest_repo, "rm", "-q", "ui2/frontend/tests/a.test.ts")
    commit(vitest_repo)
    git(vitest_repo, "branch", "-f", "main", "HEAD~1")
    code, report = run_harness(vitest_repo, tmp_path, PRE + [step("time_shift")])
    assert code == 0 and statuses(report)["time_shift"] == "skipped"


def test_the_vitest_setup_reads_the_flag_the_harness_sets():
    setup = (ROOT / "ui2/frontend/tests/setup.ts").read_text(encoding="utf-8")
    assert "process.env.%s" % lh.CLOCK_SHIFT_ENV in setup
    vite = (ROOT / "ui2/frontend/vite.config.ts").read_text(encoding="utf-8")
    assert '"./tests/setup.ts"' in vite
    assert step("time_shift")["shift_days"] == 30


# ---------------------------------------------------------------------------------------------------------------------
# 5. Class 11: the screen routes a src/screens/ change reaches

APP = """const OverviewScreen = lazyNamed(() => import("./screens/OverviewScreen"), "OverviewScreen");
const ChangesScreen = lazyNamed(() => import("./screens/ChangesScreen"), "ChangesScreen");
const PolicyScreen = lazyNamed(() => import("./screens/PolicyScreen"), "PolicyScreen");
const PRODUCT_SCREENS: Record<ScreenId, ComponentType> = {
  overview: OverviewScreen,
  changes: ChangesScreen,
  policy: PolicyScreen,
};
"""


def frontend_tree(root: Path) -> Path:
    front = root / "ui2/frontend"
    files = {"src/App.tsx": APP,
             "src/screens/OverviewScreen.tsx": 'import { Card } from "./shared/Card";\nexport const OverviewScreen = 1;\n',
             "src/screens/ChangesScreen.tsx": 'import { ChangeDiff } from "./ChangeDiff";\nexport const ChangesScreen = 1;\n',
             "src/screens/ChangeDiff.tsx": 'import { Card } from "./shared/Card";\nexport const ChangeDiff = 1;\n',
             "src/screens/shared/Card.tsx": "export const Card = 1;\n",
             "src/screens/PolicyScreen.tsx": "export const PolicyScreen = 1;\n",
             "package.json": "{}\n"}
    for rel, text in files.items():
        (front / rel).parent.mkdir(parents=True, exist_ok=True)
        (front / rel).write_text(text, encoding="utf-8")
    return front


def test_affected_screens_follow_the_import_graph(tmp_path):
    front = frontend_tree(tmp_path)
    assert lh.affected_screens(front, ["ui2/frontend/src/screens/ChangeDiff.tsx"])[0] == ["changes"]
    assert lh.affected_screens(front, ["ui2/frontend/src/screens/shared/Card.tsx"])[0] == ["overview", "changes"]
    assert lh.affected_screens(front, ["ui2/frontend/src/shell/x.ts"])[0] == []


def test_affected_screens_on_the_real_frontend(monkeypatch):
    front = ROOT / "ui2/frontend"
    monkeypatch.setattr(lh, "SCREEN_PATH", re.compile(r"^ui2/frontend/(src/(?:screens|product-modules|app-shell)/.+\.tsx?)$"))
    assert "changes" in lh.affected_screens(front, ["ui2/frontend/src/product-modules/policy/ChangesScreen.tsx"])[0]
    assert "zone_matrix" in lh.affected_screens(front, ["ui2/frontend/src/product-modules/policy/zonematrix/ZoneMatrixScreen.tsx"])[0]


def test_screen_smoke_reports_the_gap_or_runs_the_configured_command(repo, tmp_path, monkeypatch):
    frontend_tree(repo)
    write(repo, "ui2/frontend/node_modules/.keep", "")
    write(repo, ".gitignore", "node_modules/\n")
    commit(repo, "Frontend base")
    git(repo, "branch", "-f", "main", "HEAD")
    write(repo, "ui2/frontend/src/screens/ChangeDiff.tsx", 'import { Card } from "./shared/Card";\nexport const ChangeDiff = 2;\n')
    commit(repo)
    assert "screen_smoke_cmd" not in REAL_MANIFEST
    code, report = run_harness(repo, tmp_path, PRE + [step("screen_smoke")])
    check = checks(report)["screen_smoke"]
    assert code == 0 and check["status"] == "warn" and "changes" in check["detail"] and "e2e/screens.spec.ts" in check["detail"]
    assert report["screen_smoke"]["screens"] == ["changes"] and report["screen_smoke"]["gap"]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "npm").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (bin_dir / "npm").chmod(FAKE_BIN_MODE)
    monkeypatch.setenv("PATH", "%s%s%s" % (bin_dir, os.pathsep, os.environ["PATH"]))
    smoke = ["{python}", "-c", "import os; open('smoke.txt', 'w').write(os.environ['SCREEN_SMOKE_SCREENS'])"]
    code, report = run_harness(repo, tmp_path, PRE + [step("screen_smoke")], screen_smoke_cmd=smoke)
    assert code == 0 and statuses(report)["screen_smoke"] == "pass"
    assert (repo / "ui2/frontend/smoke.txt").read_text() == "changes"


# Gate data changes pull the legacy Python gate-contract tests into the tooling checks (V306, 2026-12-05)

def _gate_contract_tests():
    return sorted(p.relative_to(ROOT).as_posix() for p in ROOT.glob("tools/tests/test_*gate_contract.py"))


def test_gate_registry_fixture_change_adds_every_gate_contract_test():
    path = "ui2/capability-registry/src/main/resources/capabilities/gate_registry_fixture.yaml"
    tests = pretest_scope.gate_list([path], ROOT)["tool_tests"]
    assert _gate_contract_tests()
    assert tests == list(pretest_scope.PRETEST_TOOL_TESTS) + _gate_contract_tests()


def test_flyway_migration_change_adds_every_gate_contract_test():
    path = "ui2/persistence/src/main/resources/db/migration/V999__synthetic.sql"
    tests = pretest_scope.gate_list([path], ROOT)["tool_tests"]
    assert tests == list(pretest_scope.PRETEST_TOOL_TESTS) + _gate_contract_tests()


def test_unrelated_change_does_not_add_gate_contract_tests():
    for path in ("ui2/frontend/src/a.ts", "project/backlog.json", "ui2/worker/src/main/java/A.java"):
        assert pretest_scope.gate_list([path], ROOT)["tool_tests"] == list(pretest_scope.PRETEST_TOOL_TESTS)
