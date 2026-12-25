"""Ship failure class 41: a lane whose own diff changes a dependency file is tested on HOST-A from a lane test image.

Offline: no host, no cluster. The stale decision and the fallback path of hosta_test_run_remote.run(), the dependency
fingerprint (against the pod script's own output), the lane cache and lock, the lane image build mechanics of
hosta_test_runner_image.py with a fake kubectl, and one end-to-end fallback through the driver and the stub host.
"""
import io
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tarfile
import threading
import time
import zlib

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import hosta_test_run_remote as remote  # noqa: E402
import hosta_test_runner_image as image_build  # noqa: E402
from test_hosta_test_run import host, run_driver  # noqa: E402,F401 -- the stub host the driver tests use

MAIN_IMAGE = "registry.kube-system.svc.cluster.local/nexus-ui2-test-runner@sha256:" + "a" * 64
LANE_REF = "registry.kube-system.svc.cluster.local/nexus-ui2-test-runner-lane@sha256:" + "b" * 64
LANE_REF_2 = "registry.kube-system.svc.cluster.local/nexus-ui2-test-runner-lane@sha256:" + "c" * 64
KEY = "d" * 64
GIT_ENV = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull)


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, env=GIT_ENV, capture_output=True, text=True).stdout.strip()


def make_repo(path, files):
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q")
    for name, text in files.items():
        target = path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    git(path, "add", "-A")
    git(path, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "c")
    return git(path, "rev-parse", "HEAD")


DEPS = {
    "ui2/frontend/package.json": '{"name": "ui"}\n',
    "ui2/frontend/package-lock.json": "{}\n",
    "ui2/build.gradle.kts": "// root\n",
    "ui2/settings.gradle.kts": "include(\"service\")\n",
    "ui2/service/build.gradle.kts": "// service\n",
    "ui2/service/gradle.lockfile": "a:b:1\n",
    "ui2/settings-gradle.lockfile": "x\n",
    "ui2/gradle.properties": "p=1\n",
    "ui2/gradle/libs.versions.toml": "[versions]\n",
    "ui2/gradle/verification-metadata.xml": "<x/>\n",
    "ui2/gradle/wrapper/gradle-wrapper.properties": "w=1\n",
    "requirements-dev.txt": "pytest==1\n",
}
NOT_DEPS = {"ui2/service/src/main/java/A.java": "class A {}\n", "ui2/frontend/src/a.ts": "export {};\n",
            "ui2/frontend/node_modules/x/package.json": "{}\n", "docs/a.md": "x\n"}


# ------------------------------------------------------------------------------------------------ the fingerprint

def test_python_fingerprint_equals_the_pod_scripts_for_the_same_tree(tmp_path):
    repo = tmp_path / "lane"
    commit = make_repo(repo, {**DEPS, **NOT_DEPS})
    text = remote.fingerprint_text(remote.tree_dependency_files(str(repo), commit))
    out = tmp_path / "out"
    out.mkdir()
    archive = subprocess.run(["git", "-C", str(repo), "archive", commit], capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(out, filter="data")
    shell = subprocess.run(["bash", str(ROOT / "tools" / "delivery" / "test_runner_pod.sh"), "--fingerprint", str(out)],
                           capture_output=True, text=True, check=True).stdout
    assert text == shell and text.count("\n") == len(DEPS)


def test_the_key_follows_the_dependency_files_only(tmp_path):
    base = make_repo(tmp_path / "a", {**DEPS, **NOT_DEPS})
    other_source = make_repo(tmp_path / "b", {**DEPS, **NOT_DEPS, "ui2/service/src/main/java/A.java": "class B {}\n"})
    changed = make_repo(tmp_path / "c", {**DEPS, **NOT_DEPS, "ui2/frontend/package.json": '{"name": "ui", "x": 1}\n'})
    key = lambda repo, commit: remote.lane_key(remote.fingerprint_text(remote.tree_dependency_files(str(repo), commit)))
    assert key(tmp_path / "a", base) == key(tmp_path / "b", other_source)
    assert key(tmp_path / "a", base) != key(tmp_path / "c", changed)
    assert len(key(tmp_path / "a", base)) == 64


def test_a_tree_without_dependency_files_has_no_key_and_a_symlink_or_git_failure_is_refused(tmp_path):
    none = make_repo(tmp_path / "n", NOT_DEPS)
    assert remote.lane_key(remote.fingerprint_text(remote.tree_dependency_files(str(tmp_path / "n"), none))) is None
    link = tmp_path / "l"
    make_repo(link, NOT_DEPS)
    (link / "requirements-dev.txt").symlink_to("docs/a.md")
    git(link, "add", "-A")
    git(link, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "link")
    with pytest.raises(ValueError):
        remote.tree_dependency_files(str(link), git(link, "rev-parse", "HEAD"))
    with pytest.raises(ValueError):
        remote.tree_dependency_files(str(tmp_path / "missing"), "0" * 40)


def test_a_star_never_matches_a_leading_dot_like_the_shell_glob():
    names = {"ui2/.hidden.gradle.kts": False, "ui2/x.gradle.kts": True, "ui2/.m/build.gradle.kts": False,
             "ui2/m/build.gradle.kts": True, "ui2/a/b/build.gradle.kts": False}
    for name, expected in names.items():
        assert any(r.fullmatch(name) for r in remote.DEPENDENCY_FILES) is expected, name


def test_the_dependency_set_is_the_one_the_deploy_hook_and_pod_script_name():
    script = (ROOT / "tools" / "delivery" / "test_runner_pod.sh").read_text()
    hook = (ROOT / "tools" / "delivery" / "hosta_deploy.sh").read_text()
    for name in ("ui2/*.gradle.kts", "ui2/*/build.gradle.kts", "ui2/*/gradle.lockfile", "ui2/settings-gradle.lockfile",
                 "ui2/gradle.properties", "ui2/gradle/libs.versions.toml", "ui2/gradle/verification-metadata.xml",
                 "ui2/gradle/wrapper/gradle-wrapper.properties", "ui2/frontend/package.json",
                 "ui2/frontend/package-lock.json", "requirements-dev.txt"):
        assert name in script, name
    assert len(remote.DEPENDENCY_FILES) == 11
    for name in ("ui2/frontend/package.json", "ui2/frontend/package-lock.json", "requirements-dev.txt"):
        assert name.replace(".", "\\.") in hook


# ------------------------------------------------------------------------------------------------ cache, budget

def test_the_cache_keeps_the_newest_entries_and_refuses_a_foreign_reference(tmp_path):
    root = tmp_path / "cache"
    keys = ["%064x" % i for i in range(1, 6)]
    for i, key in enumerate(keys):
        remote.lane_cache_put(key, LANE_REF, root, keep=3)
        os.utime(root / key, (1_000_000 + i, 1_000_000 + i))
    remote.lane_cache_put("%064x" % 9, LANE_REF_2, root, keep=3)
    assert sorted(p.name for p in root.iterdir()) == sorted(["%064x" % 9, keys[4], keys[3]])
    assert remote.lane_cache_get(keys[4], root) == LANE_REF
    assert remote.lane_cache_get(keys[0], root) is None
    with pytest.raises(ValueError):
        remote.lane_cache_put(KEY, MAIN_IMAGE, root)
    (root / KEY).write_text("not a reference\n")
    assert remote.lane_cache_get(KEY, root) is None
    remote.lane_cache_drop(keys[4], root)
    assert remote.lane_cache_get(keys[4], root) is None


def test_the_build_budget_leaves_the_tests_their_reserve_and_never_exceeds_the_build_bound():
    assert remote.lane_budget(deadline=10_000, now=0) == remote.LANE_BUILD_MAX_S
    assert remote.lane_budget(deadline=2640, now=0) == min(remote.LANE_BUILD_MAX_S, 2640 - remote.LANE_TEST_RESERVE_S)
    assert remote.lane_budget(deadline=remote.LANE_TEST_RESERVE_S + remote.LANE_MIN_BUILD_S - 1, now=0) == 0
    assert remote.lane_budget(deadline=remote.LANE_TEST_RESERVE_S + remote.LANE_MIN_BUILD_S, now=0) == remote.LANE_MIN_BUILD_S
    assert remote.LANE_BUILD_MAX_S == 1200  # the deploy hook's NEXUS_TEST_RUNNER_IMAGE_TIMEOUT_S


# ------------------------------------------------------------------------------------------------ the stale decision

@pytest.fixture
def decision(tmp_path, monkeypatch):
    """remote.run() with the pod, the registry and the build replaced: `calls` lists (image, event), `answers` the pod's
    answers in order. The tree of the bundle is a real Git repository with dependency files."""
    monkeypatch.setattr(remote, "LANE_ROOT", tmp_path / "cache")
    home = tmp_path / "home"
    (home / ".config" / "nexus").mkdir(parents=True)
    (home / ".config" / "nexus" / "test-runner-image").write_text(MAIN_IMAGE + "\n")
    monkeypatch.setattr(remote, "IMAGE_RECORD", home / ".config" / "nexus" / "test-runner-image")
    source = tmp_path / "source"
    commit = make_repo(source, {**DEPS, **NOT_DEPS})
    tree = git(source, "rev-parse", commit + "^{tree}")
    git(source, "update-ref", "refs/test-run/x", commit)
    bundle = subprocess.run(["git", "-C", str(source), "bundle", "create", "-", "refs/test-run/x"], capture_output=True,
                            check=True).stdout
    calls, answers = [], []

    def fake_execute(name, commit_, repo, template, files, scope, image, started, deadline_s, state):
        calls.append(("execute", image))
        return answers.pop(0)
    monkeypatch.setattr(remote, "execute", fake_execute)
    monkeypatch.setattr(remote, "drop_job", lambda name: calls.append(("drop_job", name)))
    monkeypatch.setattr(subprocess, "run", _namespace_ok(subprocess.run))
    builds = []

    def fake_build(key, commit_, repo, limit_s, state):
        builds.append((key, limit_s))
        return state["fake_build_result"]
    state = {"poll": 0.01, "lane_build": fake_build, "fake_build_result": (LANE_REF, None)}
    payload = __import__("base64").b64encode(zlib.compress(json.dumps({"job": {}, "files": {}, "scope": {
        "java": "none", "tasks": [], "integration": False, "vitest": True}}).encode())).decode()

    def go(deadline_s=2640, name="ui2-test-run-0123456789ab"):
        try:
            return remote.run(name, commit, tree, deadline_s, payload, io.BytesIO(bundle), state)
        finally:
            import shutil
            shutil.rmtree(state.pop("work", ""), ignore_errors=True)

    class Decision:
        pass
    d = Decision()
    d.go, d.calls, d.answers, d.builds, d.state, d.commit, d.root = go, calls, answers, builds, state, commit, tmp_path / "cache"
    return d


def _namespace_ok(real):
    def run(argv, *args, **kwargs):
        if argv[:3] == ["kubectl", "get", "namespace"]:
            return subprocess.CompletedProcess(argv, 0, b"namespace/ui2-test\n", b"")
        return real(argv, *args, **kwargs)
    return run


PASS = {"status": "PASS", "reason": "none"}
STALE = {"status": "IMAGE_STALE", "reason": "dependency_files_changed",
         "summary": {"status": "IMAGE_STALE", "reason": "dependency_files_changed", "phases": []}}


def test_a_current_image_runs_once_and_never_builds(decision):
    decision.answers.append(PASS)
    assert decision.go() == PASS
    assert decision.calls == [("execute", MAIN_IMAGE)] and decision.builds == []


def test_a_stale_image_builds_one_lane_image_for_the_trees_key_and_runs_again_from_it(decision):
    decision.answers += [STALE, PASS]
    assert decision.go() == PASS
    assert decision.calls == [("execute", MAIN_IMAGE), ("drop_job", "ui2-test-run-0123456789ab"), ("execute", LANE_REF)]
    (key, limit), = decision.builds
    assert len(key) == 64 and 0 < limit <= remote.LANE_BUILD_MAX_S
    assert remote.lane_cache_get(key, decision.root) == LANE_REF
    assert (decision.root / (key + ".lock")).exists()


def test_a_cached_lane_image_is_used_first_and_a_main_image_is_never_overwritten(decision):
    decision.go_key = None
    decision.answers += [STALE, PASS, PASS]
    decision.go()
    decision.calls.clear()
    assert decision.go() == PASS
    assert decision.calls == [("execute", LANE_REF)] and len(decision.builds) == 1
    assert (remote.IMAGE_RECORD).read_text().strip() == MAIN_IMAGE


def test_a_build_that_fails_answers_stale_with_its_reason_logs_it_and_is_not_repeated_at_once(decision):
    decision.state["fake_build_result"] = (None, "lane_image_build_failed")
    decision.answers += [STALE, STALE]
    first = decision.go()
    assert first["status"] == "IMAGE_STALE" and first["reason"] == "lane_image_build_failed"
    assert first["summary"] == {"status": "IMAGE_STALE", "reason": "lane_image_build_failed", "phases": []}
    remote.validate_summary(first["summary"])
    assert len(decision.builds) == 1 and ("drop_job", "ui2-test-run-0123456789ab") not in decision.calls
    second = decision.go()  # another shard of the same run, right after the failure
    assert second["reason"] == "lane_image_build_failed" and len(decision.builds) == 1
    log = (decision.root / "lane-image.log").read_text()
    assert "lane_image_build_failed" in log and decision.commit[:12] in log and "key=" in log


def test_a_failure_older_than_the_window_is_tried_again(decision, monkeypatch):
    decision.state["fake_build_result"] = (None, "lane_image_build_timeout")
    decision.answers += [STALE, STALE]
    assert decision.go()["reason"] == "lane_image_build_timeout"
    marker, = decision.root.glob("*.failed")
    old = time.time() - remote.LANE_FAILURE_WINDOW_S - 5
    marker.write_text("%d\n" % old)
    decision.go()
    assert len(decision.builds) == 2


def test_no_time_left_for_a_build_is_stale_without_building(decision):
    decision.answers += [STALE]
    result = decision.go(deadline_s=remote.LANE_TEST_RESERVE_S + remote.LANE_MIN_BUILD_S - 60)
    assert result["reason"] == "lane_image_no_time" and decision.builds == []


def test_a_lane_image_that_still_answers_stale_is_dropped_and_falls_back(decision):
    decision.answers += [STALE, STALE]
    result = decision.go()
    assert result["status"] == "IMAGE_STALE" and result["reason"] == "lane_image_still_stale"
    assert not [p for p in decision.root.iterdir() if len(p.name) == 64]  # no cache entry survives
    assert len(decision.builds) == 1


def test_a_cached_image_the_registry_lost_is_dropped_and_built_once_more(decision):
    decision.answers += [STALE, PASS]
    decision.go()
    decision.calls.clear()
    decision.state["fake_build_result"] = (LANE_REF_2, None)
    decision.answers += [{"status": "ERROR", "reason": "image_pull"}, PASS]
    assert decision.go() == PASS
    assert decision.calls == [("execute", LANE_REF), ("drop_job", "ui2-test-run-0123456789ab"), ("execute", LANE_REF_2)]
    assert len(decision.builds) == 2


def test_a_lane_image_the_registry_cannot_serve_after_the_build_falls_back(decision):
    decision.answers += [STALE, {"status": "ERROR", "reason": "image_pull"}]
    result = decision.go()
    assert result["status"] == "IMAGE_STALE" and result["reason"] == "lane_image_unavailable"


@pytest.mark.parametrize("answer", [{"status": "FAIL", "reason": "none"}, {"status": "ERROR", "reason": "database"},
                                    {"status": "TIMEOUT", "reason": "deadline"}])
def test_only_a_stale_answer_starts_a_build(decision, answer):
    decision.answers.append(answer)
    assert decision.go() == answer and decision.builds == []


def test_a_tree_without_dependency_files_keeps_the_former_stale_answer(tmp_path, monkeypatch, decision):
    source = tmp_path / "plain"
    commit = make_repo(source, NOT_DEPS)
    git(source, "update-ref", "refs/test-run/x", commit)
    bundle = subprocess.run(["git", "-C", str(source), "bundle", "create", "-", "refs/test-run/x"], capture_output=True,
                            check=True).stdout
    payload = __import__("base64").b64encode(zlib.compress(json.dumps({"job": {}, "files": {}, "scope": {
        "java": "none", "tasks": [], "integration": False, "vitest": True}}).encode())).decode()
    decision.answers.append(STALE)
    result = remote.run("ui2-test-run-0123456789ab", commit, git(source, "rev-parse", commit + "^{tree}"), 2640, payload,
                        io.BytesIO(bundle), decision.state)
    assert result == STALE and decision.builds == []


# ------------------------------------------------------------------------------------------------ lock, build tool

def test_shards_wanting_the_same_key_build_it_once_and_the_others_reuse_it(tmp_path):
    root = tmp_path / "cache"
    built = []

    def slow_build(key, commit, repo, limit_s, state):
        built.append(key)
        time.sleep(0.4)
        return LANE_REF, None
    results = []

    def shard():
        state = {"poll": 0.02, "lane_build": slow_build}
        results.append(remote.ensure_lane_image(KEY, "1" * 40, "/nowhere", time.monotonic() + 5000, state, root))
    threads = [threading.Thread(target=shard) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert built == [KEY] and results == [(LANE_REF, None)] * 4


def test_a_shard_that_cannot_get_the_lock_in_its_budget_gives_up(tmp_path, monkeypatch):
    root = tmp_path / "cache"
    held = remote.lane_lock(KEY, root, time.monotonic() + 5, {"poll": 0.01})
    try:
        monkeypatch.setattr(remote, "lane_budget", lambda deadline, now: 0.3)
        assert remote.ensure_lane_image(KEY, "1" * 40, "/nowhere", 0, {"poll": 0.02}, root) == (None, "lane_image_wait_timeout")
    finally:
        os.close(held)


def _fake_tool(tmp_path, body):
    script = tmp_path / "tool.py"
    script.write_text(body)
    return script


def test_the_build_tool_is_a_bounded_child_with_one_reference_on_stdout(tmp_path, monkeypatch):
    state = {"poll": 0.02}
    monkeypatch.setattr(remote, "LANE_ROOT", tmp_path / "lane-root")
    monkeypatch.setenv("NEXUS_TEST_RUNNER_IMAGE_SCRIPT", str(tmp_path / "absent.py"))
    assert remote.build_lane_image(KEY, "1" * 40, "/x", 100, state) == (None, "lane_image_tool_missing")
    ok = _fake_tool(tmp_path, "import sys\nassert sys.argv[1] == 'lane-build' and '--key' in sys.argv\nprint('%s')\n" % LANE_REF)
    monkeypatch.setenv("NEXUS_TEST_RUNNER_IMAGE_SCRIPT", str(ok))
    assert remote.build_lane_image(KEY, "1" * 40, "/x", 100, state) == (LANE_REF, None)
    bad = _fake_tool(tmp_path, "print('%s')\nraise SystemExit(1)\n" % LANE_REF)
    monkeypatch.setenv("NEXUS_TEST_RUNNER_IMAGE_SCRIPT", str(bad))
    assert remote.build_lane_image(KEY, "1" * 40, "/x", 100, state) == (None, "lane_image_build_failed")
    junk = _fake_tool(tmp_path, "print('registry/other@sha256:" + "e" * 64 + "')\n")
    monkeypatch.setenv("NEXUS_TEST_RUNNER_IMAGE_SCRIPT", str(junk))
    assert remote.build_lane_image(KEY, "1" * 40, "/x", 100, state) == (None, "lane_image_build_failed")


def test_the_builders_stderr_is_kept_in_a_bounded_log_beside_the_lane_image_log(tmp_path, monkeypatch):
    root = tmp_path / "lane-root"
    monkeypatch.setattr(remote, "LANE_ROOT", root)
    state = {"poll": 0.02}
    seen = []
    real_popen = subprocess.Popen

    def popen(*args, **kwargs):
        seen.append(kwargs.get("stderr"))
        return real_popen(*args, **kwargs)
    monkeypatch.setattr(remote.subprocess, "Popen", popen)
    bad = _fake_tool(tmp_path, "import sys\nsys.stderr.write('RuntimeError: could not load the lane context\\n')\n"
                               "raise SystemExit(1)\n")
    monkeypatch.setenv("NEXUS_TEST_RUNNER_IMAGE_SCRIPT", str(bad))
    assert remote.build_lane_image(KEY, "1" * 40, "/x", 100, state) == (None, "lane_image_build_failed")
    assert seen and seen[0] is not subprocess.DEVNULL and seen[0] is not None
    log = root / remote.LANE_BUILDER_LOG
    assert log.read_text().count("could not load the lane context") == 1 and log.parent == root
    # a second failed build appends; a log that reached its cap starts afresh instead of growing
    assert remote.build_lane_image(KEY, "2" * 40, "/x", 100, state) == (None, "lane_image_build_failed")
    assert log.read_text().count("could not load the lane context") == 2
    log.write_bytes(b"x" * remote.LANE_BUILDER_LOG_MAX_BYTES)
    assert remote.build_lane_image(KEY, "3" * 40, "/x", 100, state) == (None, "lane_image_build_failed")
    assert log.stat().st_size < 1024 and "xxxx" not in log.read_text()


def test_an_unwritable_log_directory_never_blocks_the_build(tmp_path, monkeypatch):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    monkeypatch.setattr(remote, "LANE_ROOT", blocker / "lane-root")
    ok = _fake_tool(tmp_path, "print('%s')\n" % LANE_REF)
    monkeypatch.setenv("NEXUS_TEST_RUNNER_IMAGE_SCRIPT", str(ok))
    assert remote.build_lane_image(KEY, "1" * 40, "/x", 100, {"poll": 0.02}) == (LANE_REF, None)


def test_a_build_that_outlives_its_bound_is_killed(tmp_path, monkeypatch):
    # Ship failure class 8: no elapsed-time assertion. The tool records its pid before sleeping; once the call has
    # returned the timeout reason, that process must no longer exist (it was killed, not waited out).
    monkeypatch.setattr(remote, "LANE_ROOT", tmp_path / "lane-root")
    marker = tmp_path / "survived"
    pidfile = tmp_path / "tool.pid"
    slow = _fake_tool(tmp_path, "import os, time, pathlib\npathlib.Path(%r).write_text(str(os.getpid()))\n"
                                "time.sleep(30)\npathlib.Path(%r).write_text('x')\n" % (str(pidfile), str(marker)))
    monkeypatch.setenv("NEXUS_TEST_RUNNER_IMAGE_SCRIPT", str(slow))
    assert remote.build_lane_image(KEY, "1" * 40, "/x", 1, {"poll": 0.05}) == (None, "lane_image_build_timeout")
    assert pidfile.exists() and not marker.exists()
    with pytest.raises(ProcessLookupError):
        os.kill(int(pidfile.read_text()), 0)


# ------------------------------------------------------------------------------------------------ the image tool

def test_lane_names_are_derived_from_the_key_and_never_the_deploy_claim():
    claim, loader, job, tag = image_build.lane_names(KEY)
    assert claim == "ui2-lane-ctx-" + KEY[:12] and loader == "ui2-lane-loader-" + KEY[:12]
    assert job == "ui2-lane-image-" + KEY[:12] and tag == "lane-" + KEY[:24]
    assert "ui2-build-context" not in (claim, loader) and job != image_build.NAME
    for bad in ("", "x" * 64, KEY[:-1], KEY.upper()):
        with pytest.raises(ValueError):
            image_build.lane_names(bad)


def test_the_lane_repository_is_not_the_main_runner_repository_the_prune_counts():
    assert image_build.LANE_REPOSITORY != image_build.REPOSITORY
    assert not image_build.LANE_REPOSITORY.startswith(image_build.REPOSITORY + "@")
    assert remote.LANE_IMAGE.fullmatch(LANE_REF) and not remote.LANE_IMAGE.fullmatch(MAIN_IMAGE)
    assert remote.IMAGE.fullmatch(LANE_REF) and remote.IMAGE.fullmatch(MAIN_IMAGE)


def _build_template():
    return {"kind": "Job", "metadata": {"name": "ui2-image-build"}, "spec": {"template": {"spec": {
        "containers": [{"name": "builder", "args": ["--context=dir:///workspace", "--cache-repo=r/c", "--insecure"]}],
        "volumes": [{"name": "context", "persistentVolumeClaim": {"claimName": "ui2-build-context"}},
                    {"name": "corp-ca", "configMap": {"name": "corp-ca"}}]}}}}


def test_the_lane_job_builds_into_the_lane_repository_from_its_own_claim_and_leaves_the_main_job_as_it_was():
    commit = "1" * 40
    claim, _, name, tag = image_build.lane_names(KEY)
    job = image_build.job_for(_build_template(), commit, name=name, destination=image_build.LANE_REPOSITORY + ":" + tag,
                              claim=claim, deadline_s=900)
    volumes = {v["name"]: v for v in job["spec"]["template"]["spec"]["volumes"]}
    assert volumes["context"]["persistentVolumeClaim"] == {"claimName": claim} and "corp-ca" in volumes
    args = job["spec"]["template"]["spec"]["containers"][0]["args"]
    assert "--destination=%s:%s" % (image_build.LANE_REPOSITORY, tag) in args
    assert not any(a.startswith("--destination=" + image_build.REPOSITORY + ":") for a in args)
    assert job["metadata"]["name"] == name and job["spec"]["activeDeadlineSeconds"] == 900
    main = image_build.job_for(_build_template(), commit)
    assert main["metadata"]["name"] == image_build.NAME and main["spec"]["activeDeadlineSeconds"] == image_build.DEADLINE_S
    assert main["spec"]["template"]["spec"]["volumes"][0]["persistentVolumeClaim"] == {"claimName": "ui2-build-context"}
    assert "--destination=%s:%s" % (image_build.REPOSITORY, commit[:12]) in main["spec"]["template"]["spec"]["containers"][0]["args"]
    template = _build_template()
    template["spec"]["template"]["spec"]["volumes"] = []
    with pytest.raises(ValueError):
        image_build.job_for(template, commit, name=name, claim=claim)


def test_the_lane_loader_is_the_deploy_loader_pointed_at_the_lane_claim():
    import yaml
    template = yaml.safe_load((ROOT / image_build.LANE_LOADER_MANIFEST).read_text())
    pod = image_build.lane_loader(template, "ui2-lane-loader-x", "ui2-lane-ctx-x")
    assert pod["metadata"]["name"] == "ui2-lane-loader-x" and template["metadata"]["name"] == "ui2-build-context-loader"
    assert pod["spec"]["volumes"] == [{"name": "context", "persistentVolumeClaim": {"claimName": "ui2-lane-ctx-x"}}]
    claim = image_build.lane_claim("ui2-lane-ctx-x")
    assert claim["spec"]["accessModes"] == ["ReadWriteOnce"] and claim["metadata"]["namespace"] == "ui2-build"
    with pytest.raises(ValueError):
        image_build.lane_loader({"kind": "Pod", "metadata": {"namespace": "other"}}, "a", "b")


def test_the_lane_context_has_the_lane_sources_and_the_hosts_recipe_and_host_directories(tmp_path):
    lane = tmp_path / "lane"
    commit = make_repo(lane, {**DEPS, "ui2/service/src/A.java": "lane\n", "ui2/Containerfile.test-runner": "FROM lane-recipe\n",
                              "ui2/.ca/.gitkeep": "", "tools/delivery/other.sh": "not in the context\n"})
    deployed = tmp_path / "deployed"
    (deployed / "tools" / "delivery").mkdir(parents=True)
    (deployed / "ui2" / ".gradle-home" / "wrapper").mkdir(parents=True)
    (deployed / "ui2" / ".gradle-home" / "wrapper" / "dist.zip").write_text("zip\n")
    (deployed / "ui2" / ".ca").mkdir()
    (deployed / "ui2" / ".ca" / "corp.pem").write_text("pem\n")
    (deployed / "ui2" / "Containerfile.test-runner").write_text("FROM main-recipe\n")
    for name in image_build.RUNNER_FILES:
        if name != "requirements-dev.txt":
            (deployed / name).write_text("main " + name + "\n")
    out = tmp_path / "context.tar"
    image_build.lane_context_tar(lane, commit, out, deployed)
    with tarfile.open(out) as tar:
        names = tar.getnames()
        read = lambda n: tar.extractfile(n).read().decode()
        assert read("ui2/service/src/A.java") == "lane\n" and read("requirements-dev.txt") == DEPS["requirements-dev.txt"]
        assert read("ui2/frontend/package.json") == DEPS["ui2/frontend/package.json"]
        assert read("ui2/Containerfile.test-runner") == "FROM main-recipe\n"
        assert read("tools/delivery/test_runner_pod.sh") == "main tools/delivery/test_runner_pod.sh\n"
        assert read("ui2/.gradle-home/wrapper/dist.zip") == "zip\n" and read("ui2/.ca/corp.pem") == "pem\n"
    assert len(names) == len(set(names)) and "tools/delivery/other.sh" not in names and "ui2/.ca/.gitkeep" not in names


def test_the_lane_context_keeps_the_lanes_ca_directory_when_the_host_has_none(tmp_path):
    lane = tmp_path / "lane"
    commit = make_repo(lane, {**DEPS, "ui2/.ca/.gitkeep": "", "ui2/Containerfile.test-runner": "x\n"})
    deployed = tmp_path / "deployed"
    (deployed / "tools" / "delivery").mkdir(parents=True)
    (deployed / "ui2").mkdir(exist_ok=True)
    (deployed / "ui2" / "Containerfile.test-runner").write_text("main\n")
    for name in image_build.RUNNER_FILES:
        if name != "requirements-dev.txt":
            (deployed / name).write_text("m\n")
    out = tmp_path / "context.tar"
    image_build.lane_context_tar(lane, commit, out, deployed)
    with tarfile.open(out) as tar:
        assert "ui2/.ca/.gitkeep" in tar.getnames()


class FakeCluster:
    """kubectl for lane_build(): records every call; `fail_at` makes the named step raise."""

    def __init__(self, fail_at=None):
        self.calls, self.fail_at = [], fail_at

    def kubectl(self, *args, **kwargs):
        self.calls.append((args, kwargs.get("input")))
        if args[:2] == ("create", "--dry-run=client"):
            import yaml
            path = Path(args[3])
            if path.name == "build-job-proxy.yaml":
                return json.dumps(_build_template())
            return json.dumps(yaml.safe_load(path.read_text()))
        if self.fail_at and args[0] == self.fail_at:
            raise RuntimeError("kubectl failed")
        return ""


@pytest.fixture
def lane_env(tmp_path, monkeypatch):
    lane = tmp_path / "lane"
    commit = make_repo(lane, {**DEPS, "ui2/Containerfile.test-runner": "x\n"})
    deployed = tmp_path / "deployed"
    (deployed / "tools" / "delivery").mkdir(parents=True)
    (deployed / "deploy" / "ui2-image-build").mkdir(parents=True)
    (deployed / "deploy" / "ui2-image-build" / "20-context-loader.yaml").write_text(
        (ROOT / image_build.LANE_LOADER_MANIFEST).read_text())
    (deployed / "ui2").mkdir(exist_ok=True)
    (deployed / "ui2" / "Containerfile.test-runner").write_text("main\n")
    for name in image_build.RUNNER_FILES:
        if name != "requirements-dev.txt":
            (deployed / name).write_text("m\n")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    execs = []
    real_run = subprocess.run

    def run(argv, *args, **kwargs):
        if argv[0] == "kubectl":
            execs.append(argv)
            if kwargs.get("stdin") is not None:
                kwargs["stdin"].read()
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        return real_run(argv, *args, **kwargs)
    monkeypatch.setattr(image_build.subprocess, "run", run)
    cluster = FakeCluster()
    monkeypatch.setattr(image_build.builds, "kubectl", cluster.kubectl)
    return dict(lane=lane, commit=commit, deployed=deployed, cluster=cluster, execs=execs)


def test_a_lane_build_uses_its_own_claim_job_and_repository_and_removes_everything(lane_env, monkeypatch):
    monkeypatch.setattr(image_build, "wait_for_digest", lambda name, commit, repository, limit, *a: repository + "@sha256:" + "b" * 64)
    reference = image_build.lane_build(KEY, lane_env["commit"], lane_env["lane"], 900, checkout=lane_env["deployed"])
    assert reference == LANE_REF
    claim, loader, job, tag = image_build.lane_names(KEY)
    calls = lane_env["cluster"].calls
    created = [json.loads(inp) for args, inp in calls if args[:1] == ("create",) and inp]
    assert [c["kind"] for c in created] == ["PersistentVolumeClaim", "Pod", "Job"]
    assert created[0]["metadata"]["name"] == claim and created[1]["metadata"]["name"] == loader
    assert created[2]["metadata"]["name"] == job
    assert created[2]["spec"]["template"]["spec"]["volumes"][0]["persistentVolumeClaim"] == {"claimName": claim}
    everything = json.dumps(calls) + json.dumps(lane_env["execs"])
    assert "ui2-build-context-loader" not in everything and '"claimName": "ui2-build-context"' not in everything
    assert any(a[:3] == ("delete", "pvc", claim) for a, _ in calls[-3:])
    assert any(a[:3] == ("delete", "job", job) for a, _ in calls[-3:])
    assert [e for e in lane_env["execs"] if "exec" in e and loader in e], "the context is streamed into the lane loader"


def test_the_loader_fixes_permissions_of_the_extracted_entries_and_never_of_the_mount_root(lane_env, monkeypatch):
    monkeypatch.setattr(image_build, "wait_for_digest", lambda *a: LANE_REF)
    image_build.lane_build(KEY, lane_env["commit"], lane_env["lane"], 900, checkout=lane_env["deployed"])
    command = [e[-1] for e in lane_env["execs"] if "exec" in e][0]
    assert command == image_build.LANE_LOAD_COMMAND
    assert "-mindepth 1" in command and "chmod -R" not in command
    assert not re.search(r"chmod\s+\S*\s*/workspace\s*($|&|;)", command)


def test_a_failing_context_load_reports_the_bounded_stderr_tail_and_still_cleans_up(lane_env, monkeypatch):
    real_run = image_build.subprocess.run
    noise = b"x" * 5000
    message = b"chmod: changing permissions of '/workspace': Operation not permitted\n\xff"

    def run(argv, *args, **kwargs):
        if argv[0] == "kubectl" and "exec" in argv:
            kwargs["stdin"].read()
            return subprocess.CompletedProcess(argv, 1, b"", noise + message)
        return real_run(argv, *args, **kwargs)
    monkeypatch.setattr(image_build.subprocess, "run", run)
    monkeypatch.setattr(image_build, "wait_for_digest", lambda *a: LANE_REF)
    with pytest.raises(RuntimeError) as failure:
        image_build.lane_build(KEY, lane_env["commit"], lane_env["lane"], 900, checkout=lane_env["deployed"])
    text = str(failure.value)
    assert text.startswith("could not load the lane context: ") and "Operation not permitted" in text
    assert len(text) < 1024 + 100 and "\ufffd" in text
    assert lane_env["cluster"].calls[-1][0][:3] == ("delete", "pvc", image_build.lane_names(KEY)[0])


@pytest.mark.parametrize("step", ["wait", "create"])
def test_a_failing_lane_build_still_removes_claim_loader_and_job(lane_env, monkeypatch, step):
    cluster = lane_env["cluster"]
    cluster.fail_at = step
    monkeypatch.setattr(image_build, "wait_for_digest", lambda *a: LANE_REF)
    with pytest.raises(RuntimeError):
        image_build.lane_build(KEY, lane_env["commit"], lane_env["lane"], 900, checkout=lane_env["deployed"])
    claim, loader, job, _ = image_build.lane_names(KEY)
    deletes = [a for a, _ in cluster.calls if a[0] == "delete"]
    assert ("delete", "pvc", claim) == deletes[-1][:3] and any(d[:3] == ("delete", "job", job) for d in deletes[-3:])


def test_a_build_that_ends_in_failure_or_a_timeout_of_the_job_still_cleans_up(lane_env, monkeypatch):
    def broken(*args):
        raise RuntimeError("test-runner image build timed out")
    monkeypatch.setattr(image_build, "wait_for_digest", broken)
    with pytest.raises(RuntimeError):
        image_build.lane_build(KEY, lane_env["commit"], lane_env["lane"], 900, checkout=lane_env["deployed"])
    assert lane_env["cluster"].calls[-1][0][:3] == ("delete", "pvc", image_build.lane_names(KEY)[0])


def test_a_lane_build_is_bounded_by_the_deploy_builder_deadline_and_needs_time(lane_env, monkeypatch):
    seen = []
    monkeypatch.setattr(image_build, "wait_for_digest", lambda name, commit, repository, limit, *a: seen.append(limit) or LANE_REF)
    image_build.lane_build(KEY, lane_env["commit"], lane_env["lane"], 10 ** 6, checkout=lane_env["deployed"])
    assert 0 < seen[0] <= image_build.DEADLINE_S
    with pytest.raises(ValueError):
        image_build.lane_build(KEY, lane_env["commit"], lane_env["lane"], 30, checkout=lane_env["deployed"])
    with pytest.raises(ValueError):
        image_build.lane_build(KEY, "nothex", lane_env["lane"], 900, checkout=lane_env["deployed"])


# ------------------------------------------------------------------------------------------------ end to end

def test_through_the_driver_a_lane_dependency_change_without_a_build_tool_falls_back_with_a_logged_reason(host):
    """The pod answers IMAGE_STALE; this stub host has no deployed build tool: exit 3 (the Mac runs the scope), the reason
    is a lane_image_* token the harness names, and the Job is deleted exactly once."""
    repo = host["repo"]
    (repo / "ui2" / "frontend").mkdir(parents=True, exist_ok=True)
    (repo / "ui2" / "frontend" / "package.json").write_text('{"name": "ui"}\n')
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "dep")
    stale = {"status": "IMAGE_STALE", "reason": "dependency_files_changed", "phases": []}
    code, result = run_driver(host, FAKE_SUMMARY="TESTRUN_SUMMARY " + json.dumps(stale),
                              NEXUS_TEST_RUNNER_IMAGE_SCRIPT=str(host["home"] / "absent-tool.py"))
    assert code == 3 and result["status"] == "IMAGE_STALE" and result["reason"] == "lane_image_tool_missing"
    assert result["summary"] == {"status": "IMAGE_STALE", "reason": "lane_image_tool_missing", "phases": []}
    log = (host["home"] / ".config" / "nexus" / "lane-test-images" / "lane-image.log").read_text()
    assert "lane_image_tool_missing" in log and "commit=" in log
    deleted = (host["state"] / "deleted").read_text().split()
    assert deleted == [result["run"]]
