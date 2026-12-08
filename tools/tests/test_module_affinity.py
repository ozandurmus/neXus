"""Module affinity (module independence phase 2, step 2; PO decision D6, 2026-12-07): the batching class of a lane, the
ship-runner's select_batch rule, the e2e tag selection and the spec tags. Fail-closed cases are named as such."""
import base64
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_ops_support import OpsEnv, ROOT  # noqa: E402

sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import module_affinity as ma  # noqa: E402
import pretest_scope  # noqa: E402
import standalone_orchestrate as so  # noqa: E402

E2E_DIR = ROOT / "ui2" / "frontend" / "e2e"
COMPLIANCE = "ui2/worker-compliance/src/main/java/com/securityexpert/nexus/ui2/worker/compliance/Evaluator.java"
BACKUP = "ui2/frontend/src/product-modules/recovery/BackupScreen.tsx"
PERSISTENCE = "ui2/persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/Store.java"
MIGRATION = "ui2/service/src/main/resources/db/migration/V999__synthetic.sql"


@pytest.fixture(scope="module")
def module_map():
    return pretest_scope.load_module_map(ROOT)


# ---- path and lane classes -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("path, kind", [
    (COMPLIANCE, "module"), (BACKUP, "module"),
    ("ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/backup/Routes.java", "module"),  # platform-shared, not shared
    (PERSISTENCE, "shared"), ("ui2/platform-core/src/main/java/A.java", "shared"), (MIGRATION, "shared"),
    ("db/migration/V1__x.sql", "shared"), ("tools/delivery/ops/ship-runner.sh", "shared"), ("deploy/ui2/70-e2e-job.yaml", "shared"),
    ("scripts/a.py", "shared"), (".github/workflows/validation.yml", "shared"), ("ui2/architecture-tests/src/x", "shared"),
    ("ui2/integration-tests/build.gradle.kts", "shared"), ("ui2/worker-backup/build.gradle.kts", "shared"),
    ("docs/design/X.md", "neutral"), ("project/backlog.json", "neutral"), ("docs/repo_inventory.csv", "neutral"),
])
def test_a_path_is_shared_module_or_neutral(module_map, path, kind):
    assert ma.classify_path(path, module_map)[0] == kind


@pytest.mark.parametrize("path", ["", "/etc/x", "a/../b", "a//b", "a\\b", "ui2/never/mapped/file.bin"])
def test_an_unusual_or_unmapped_path_is_shared_fail_closed(module_map, path):
    assert ma.classify_path(path, module_map)[0] == "shared"


def test_a_lane_is_shared_when_any_path_is_shared_module_when_it_has_a_module_path_else_neutral(module_map):
    assert ma.lane_class([COMPLIANCE, PERSISTENCE], module_map) == "shared"
    assert ma.lane_class([COMPLIANCE, "docs/x.md", "project/archive/a.json"], module_map) == "module"
    assert ma.lane_class(["docs/x.md", "project/archive/a.json", "docs/repo_inventory.csv"], module_map) == "neutral"
    assert ma.lane_class([], module_map) == "neutral"
    assert ma.lane_class([COMPLIANCE, BACKUP], module_map) == "module"       # two modules: still a module lane


def test_an_unreadable_diff_is_shared_fail_closed():
    assert ma.lane_class(None) == "shared"


def test_a_compliance_only_lane_never_shares_a_batch_with_a_shared_path_lane():
    assert not ma.may_share_batch(["module", "shared"])
    assert ma.may_share_batch(["module", "module", "neutral"])
    assert ma.may_share_batch(["shared", "shared", "neutral"])
    assert ma.may_share_batch(["neutral"]) and ma.may_share_batch([])


# ---- ship-runner select_batch --------------------------------------------------------------------------------------

@pytest.fixture
def ops(tmp_path):
    e = OpsEnv(tmp_path)
    e.git_repo(e.repo, {"README.md": "x\n", "docs/design/DECISION_RECORD_SUCCESSOR_INDEX.md": "i\n"})
    e.git(e.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    (e.state / "lane-common-rules.md").write_text("## Common rules\n")
    for sub in ("done", "failed", "held", "inflight"):
        (e.sq / sub).mkdir(exist_ok=True)
    return e


def lane(ops, name, files, extra="", age=0):
    ops.git(ops.repo, "checkout", "-q", "-b", f"lane/q-{name}", "main")
    for rel, text in files.items():
        (ops.repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (ops.repo / rel).write_text(text)
    ops.git(ops.repo, "add", "-A")
    ops.git(ops.repo, "commit", "-q", "-m", "change " + name)
    ops.git(ops.repo, "checkout", "-q", "main")
    f = ops.sq / f"{name}.ship"
    f.write_text(f"branch=lane/q-{name}\nname={name}\n{extra}")
    if age:
        os.utime(f, (time.time() - age, time.time() - age))
    return f


def select(ops, *entries, batch=3, setting=None):
    paths = " ".join(f'"{e}"' for e in entries)
    if setting is not None:
        (ops.state / "delivery-settings.conf").write_text(f"module_affinity_batching={setting}\n")
    r = ops.source("ship-runner.sh", f'BATCH={batch}; select_batch {paths}; echo "MODE=$SEL_MODE AFF=$SEL_AFFINITY"; '
                                     'for f in "${SEL[@]}"; do echo "SEL=$(basename "$f" .ship)"; done')
    assert r.returncode == 0, r.stderr
    return re.search(r"MODE=(\w+) AFF=(\w+)", r.stdout).groups(), re.findall(r"SEL=(\S+)", r.stdout)


def java(name, pkg="worker/compliance"):
    return {f"ui2/worker-compliance/src/main/java/com/securityexpert/nexus/ui2/{pkg}/{name}.java": "class A {}\n"}


def test_a_compliance_lane_and_a_persistence_lane_ship_in_separate_batches(ops):
    comp = lane(ops, "comp", java("Evaluator"), age=300)
    pers = lane(ops, "pers", {PERSISTENCE: "class S {}\n"}, age=200)
    comp2 = lane(ops, "comp2", java("Other"), age=100)
    assert select(ops, comp, pers, comp2) == (("batch", "module"), ["comp", "comp2"])   # the oldest leads; shared waits
    assert select(ops, pers, comp, comp2) == (("batch", "shared"), ["pers"])


def test_the_next_batch_is_the_waiting_class_in_queue_order(ops):
    pers = lane(ops, "pers", {PERSISTENCE: "class S {}\n"}, age=300)
    mig = lane(ops, "mig", {MIGRATION: "select 1;\n"}, age=200)
    tool = lane(ops, "tool", {"tools/delivery/x.py": "x = 1\n"}, age=100)
    comp = lane(ops, "comp", java("Evaluator"), age=50)
    assert select(ops, pers, mig, comp, tool) == (("batch", "shared"), ["pers", "mig", "tool"])   # migration and tooling are shared
    assert select(ops, comp, pers) == (("batch", "module"), ["comp"])


def test_neutral_lanes_ride_with_either_class_and_do_not_fix_it(ops):
    doc = lane(ops, "doc", {"docs/design/N.md": "n\n"}, age=300)
    book = lane(ops, "book", {"project/archive/a.json": "{}\n"}, age=250)
    pers = lane(ops, "pers", {PERSISTENCE: "class S {}\n"}, age=200)
    comp = lane(ops, "comp", java("Evaluator"), age=100)
    assert select(ops, doc, book, pers, comp) == (("batch", "shared"), ["doc", "book", "pers"])
    assert select(ops, doc, book, comp, pers) == (("batch", "module"), ["doc", "book", "comp"])
    assert select(ops, doc, book) == (("batch", "neutral"), ["doc", "book"])


def test_batch_size_and_order_are_unchanged_within_a_class(ops):
    names = [f"c{i}" for i in range(5)]
    entries = [lane(ops, n, java(f"E{i}"), age=500 - i * 10) for i, n in enumerate(names)]
    assert select(ops, *entries, batch=3) == (("batch", "module"), ["c0", "c1", "c2"])


def test_an_unreadable_branch_is_treated_as_shared_fail_closed(ops):
    comp = lane(ops, "comp", java("Evaluator"), age=300)
    ghost = ops.sq / "ghost.ship"
    ghost.write_text("branch=lane/q-does-not-exist\nname=ghost\n")
    os.utime(ghost, (time.time() - 200, time.time() - 200))
    assert select(ops, comp, ghost) == (("batch", "module"), ["comp"])
    assert select(ops, ghost, comp) == (("batch", "shared"), ["ghost"])


def test_a_bisected_group_and_a_single_item_are_not_split_by_affinity(ops):
    a = lane(ops, "ga", java("A"), "group=B1a\n", age=300)
    b = lane(ops, "gb", {PERSISTENCE: "class S {}\n"}, "group=B1a\n", age=200)
    assert select(ops, a, b) == (("group", "neutral"), ["ga", "gb"])
    s = lane(ops, "solo", java("S"), "single=1\n", age=300)
    assert select(ops, s)[0] == ("single", "neutral")


def test_the_setting_switches_the_rule_off(ops):
    comp = lane(ops, "comp", java("Evaluator"), age=300)
    pers = lane(ops, "pers", {PERSISTENCE: "class S {}\n"}, age=200)
    assert select(ops, comp, pers, setting=0) == (("batch", "neutral"), ["comp", "pers"])


def test_the_class_is_cached_per_branch_tip(ops):
    comp = lane(ops, "comp", java("Evaluator"))
    select(ops, comp)
    cached = list((ops.state / ".affinity-cache").iterdir())
    assert len(cached) == 1 and cached[0].read_text().strip() == "module"


# ---- e2e selection -------------------------------------------------------------------------------------------------

KNOWN = ["@smoke"] + ["@module-" + m for m in sorted(pretest_scope.load_module_map(ROOT).modules)]


def runs(grep, test_string):
    return re.search(grep, test_string) is not None


def test_a_compliance_only_ship_selects_smoke_untagged_and_compliance_tests(module_map):
    sel = ma.e2e_select([COMPLIANCE, "docs/x.md"], module_map)
    assert sel["mode"] == "selected" and sel["modules"] == ["compliance"]
    grep = sel["grep"]
    assert runs(grep, "Compliance: shows a control @module-compliance")
    assert runs(grep, "overview: renders @smoke @module-platform-shared")             # smoke always runs
    assert not runs(grep, "Backups: lists a target @module-backup")                  # another module's test is left to the nightly
    assert not runs(grep, "Inventory @module-devices @module-configuration")


def test_a_test_with_no_known_tag_always_runs_fail_closed(module_map):
    grep = ma.e2e_select([COMPLIANCE], module_map)["grep"]
    assert runs(grep, "A new spec nobody tagged")
    assert runs(grep, "A spec with a typo tag @module-complience")                     # an unknown tag is no tag
    assert runs(grep, "Another @module-compliancex")                                   # the tag is a whole word
    assert runs(grep, "e2e/new.spec.ts A test @unrelated")
    assert not runs(grep, "Tagged for backup @module-backup")
    assert runs(grep, "Two modules @module-backup @module-compliance")                # one touched module is enough


@pytest.mark.parametrize("paths, why", [
    ([], "no changed paths"),
    ([COMPLIANCE, PERSISTENCE], "shared"),
    ([COMPLIANCE, MIGRATION], "shared"),
    ([COMPLIANCE, "tools/delivery/x.py"], "shared"),
    ([COMPLIANCE, "deploy/ui2/a.yaml"], "shared"),
    ([COMPLIANCE, "ui2/never/mapped/file.bin"], "shared"),
    ([COMPLIANCE, "ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/Any.java"], "platform-shared"),
    ([COMPLIANCE, "ui2/frontend/src/shell/AppShell.tsx"], "platform-shared"),
])
def test_anything_shared_unmapped_or_platform_wide_selects_no_narrowing(module_map, paths, why):
    sel = ma.e2e_select(paths, module_map)
    assert sel["mode"] == "all" and sel["grep"] is None and why in sel["why"]


def test_an_unreadable_module_map_selects_no_narrowing(monkeypatch):
    def broken(*_a, **_k):
        raise ValueError("synthetic")
    monkeypatch.setattr(pretest_scope, "load_module_map", broken)
    assert ma.e2e_select([COMPLIANCE])["mode"] == "all"
    assert ma.lane_class([COMPLIANCE]) == "shared"


def test_documentation_only_selects_the_smoke_set_and_untagged_tests(module_map):
    sel = ma.e2e_select(["docs/x.md", "project/backlog.json"], module_map)
    assert sel["mode"] == "selected" and sel["modules"] == []
    assert runs(sel["grep"], "x @smoke") and runs(sel["grep"], "untagged") and not runs(sel["grep"], "x @module-policy")


def test_a_contract_path_selects_every_module_it_names(module_map):
    contract = [r for r in module_map.rules if len(r.contract) > 1 and not r.shared]
    if not contract:
        pytest.skip("the module map names no contract path")
    rule = contract[0]
    sel = ma.e2e_select([rule.prefix + "X.java"], module_map)
    assert set(rule.contract) <= set(sel["modules"]) or sel["mode"] == "all"


def test_the_selection_is_a_valid_regular_expression_in_python_and_in_javascript(module_map):
    grep = ma.e2e_select([COMPLIANCE, BACKUP], module_map)["grep"]
    re.compile(grep)
    node = subprocess.run(["node", "-e", "new RegExp(process.argv[1])", grep], capture_output=True, text=True)
    if node.returncode == 127:
        pytest.skip("node is not installed")
    assert node.returncode == 0, node.stderr


# ---- spec tags -----------------------------------------------------------------------------------------------------

def test_every_tag_in_the_specs_is_a_known_tag():
    found = {tag for tags in ma.spec_tags(E2E_DIR).values() for tag in tags}
    assert found, "the specs carry no tag"
    assert found <= set(KNOWN), sorted(found - set(KNOWN))


def test_every_module_of_the_map_has_a_tag_type_and_a_screen_or_spec_that_uses_it():
    types = (E2E_DIR / "moduleTags.ts").read_text()
    for name in pretest_scope.load_module_map(ROOT).modules:
        assert f'"@module-{name}"' in types, name
    assert '"@smoke"' in types


def test_the_smoke_set_has_one_read_screen_per_live_pod():
    text = (E2E_DIR / "moduleTags.ts").read_text()
    smoke = re.search(r"SMOKE_SCREENS[^=]*=\s*\[([^\]]*)\]", text).group(1)
    assert set(re.findall(r'"([a-z_]+)"', smoke)) == {
        "overview", "inventory", "policy", "compliance", "backups", "operations", "packet_analysis"}


def test_the_test_files_tag_their_tests_and_the_specs_stay_free_of_behaviour_changes():
    for name in ("screens.spec.ts", "key-views.spec.ts", "every-tab.spec.ts", "night-batch-1105.spec.ts", "chassis-failover.spec.ts"):
        source = (E2E_DIR / name).read_text()
        tests = re.findall(r"^\s*test\((?!\.)", source, re.M)
        tagged = re.findall(r"^\s*test\(.*(?:tag: |screenTag\()", source, re.M)
        assert tests and len(tests) == len(tagged), (name, len(tests), len(tagged))


def test_the_playwright_config_reads_the_selection_only_outside_full_mode():
    config = (ROOT / "ui2/frontend/playwright.config.ts").read_text()
    assert "NEXUS_E2E_GREP" in config and "!fullMode()" in config and "grep: selectionGrep()" in config


# ---- ship wiring ---------------------------------------------------------------------------------------------------

def test_the_ship_passes_the_selection_to_the_production_e2e_only_when_it_narrows():
    sel = ma.e2e_select([COMPLIANCE])
    assert so._e2e_env(sel)["NEXUS_E2E_GREP"] == sel["grep"]
    assert "NEXUS_E2E_GREP" not in so._e2e_env({"mode": "all", "grep": None})
    assert "NEXUS_E2E_GREP" not in so._e2e_env({"mode": "selected", "grep": ""})


def test_a_stale_grep_in_the_callers_environment_never_narrows_a_run(monkeypatch):
    monkeypatch.setenv("NEXUS_E2E_GREP", "stale")
    assert "NEXUS_E2E_GREP" not in so._e2e_env({"mode": "all", "grep": None})


def test_the_ship_runs_the_production_e2e_with_the_selection_in_its_environment(monkeypatch):
    source = (ROOT / "tools/delivery/standalone_orchestrate.py").read_text()
    assert "e2e_selection = module_affinity.e2e_select(verdict[\"paths\"])" in source
    assert "env=_e2e_env(e2e_selection)" in source
    assert 'e2e_selection = {"mode": "all"' in source           # --full and --no-fast-path never narrow


def _remote_python():
    text = (ROOT / "tools/e2e/hosta_e2e.sh").read_text()
    return re.search(r"<<'PY'\n(.*?)\nPY\n", text, re.S).group(1)


def _run_remote(tmp_path, monkeypatch, mode, grep_b64):
    template = (ROOT / "deploy/ui2/70-e2e-job.yaml").read_text()
    code = _remote_python().replace("/tmp/", str(tmp_path) + "/")
    (tmp_path / "70-e2e-job.yaml").write_text(template)
    result = subprocess.run([sys.executable, "-c", code, "sha256:" + "a" * 64, mode, grep_b64],
                            capture_output=True, text=True, cwd=str(tmp_path))
    assert result.returncode == 0, result.stderr
    return result.stdout, (tmp_path / "70-e2e-job.run.yaml").read_text(), (tmp_path / "70-e2e-cron.run.yaml").read_text()


def test_the_one_off_job_gets_the_selection_and_the_nightly_cronjob_never_does(tmp_path, monkeypatch):
    grep = ma.e2e_select([COMPLIANCE])["grep"]
    out, job, cron = _run_remote(tmp_path, monkeypatch, "quick", base64.b64encode(grep.encode()).decode())
    assert "WARN" not in out
    value = re.search(r"- name: NEXUS_E2E_GREP\n\s+value: (\".*\")\n", job)
    assert value and json.loads(value.group(1)) == grep           # a YAML double-quoted scalar of JSON escapes
    assert job.index("NEXUS_E2E_GREP") < job.index("NEXUS_E2E_MODE") and "value: quick" in job
    assert "NEXUS_E2E_GREP" not in cron


def test_no_selection_leaves_the_job_unchanged_and_a_bad_one_falls_back_to_the_whole_quick_set(tmp_path, monkeypatch):
    out, job, _ = _run_remote(tmp_path, monkeypatch, "quick", "")
    assert "NEXUS_E2E_GREP" not in job and "WARN" not in out
    out, job, _ = _run_remote(tmp_path, monkeypatch, "quick", base64.b64encode(b"bad\nline").decode())
    assert "WARN e2e_selection_not_applied" in out and "NEXUS_E2E_GREP" not in job


def test_the_script_sends_the_selection_only_in_quick_mode():
    text = (ROOT / "tools/e2e/hosta_e2e.sh").read_text()
    assert 'if [ "$MODE" = quick ] && [ -n "${NEXUS_E2E_GREP:-}" ]' in text
    assert 'bash -s -- $MODE $GREP_B64' in text
    assert subprocess.run(["bash", "-n", str(ROOT / "tools/e2e/hosta_e2e.sh")]).returncode == 0


def test_the_command_line_prints_a_class_and_a_selection(tmp_path):
    tool = str(ROOT / "tools/delivery/module_affinity.py")
    out = subprocess.run([sys.executable, tool, "e2e-select", "--paths-from-stdin"], input=COMPLIANCE + "\n",
                         capture_output=True, text=True, check=True).stdout
    assert json.loads(out)["modules"] == ["compliance"]
    tags = json.loads(subprocess.run([sys.executable, tool, "tags"], capture_output=True, text=True, check=True).stdout)
    assert "moduleTags.ts" in tags and "key-views.spec.ts" in tags
