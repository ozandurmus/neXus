import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "delivery"))
import hosta_registry_prune as prune  # noqa: E402

DIGEST_OLD = "sha256:" + "a" * 64
DIGEST_OTHER = "sha256:" + "b" * 64


class FakeKube:
    def __init__(self, build_pods=(), build_jobs=(), namespaces=("kube-system",), images="", fail=None):
        self.build_pods, self.build_jobs, self.namespaces = build_pods, build_jobs, namespaces
        self.images, self.fail = images, fail
        self.calls = []

    def __call__(self, cmd):
        cmd = list(cmd)
        self.calls.append(cmd)
        if self.fail and self.fail(cmd):
            return 1, ""
        joined = " ".join(cmd)
        if "-n ui2-build get pods" in joined:
            return 0, json.dumps({"items": [{"status": {"phase": p}} for p in self.build_pods]})
        if "-n ui2-build get jobs" in joined:
            return 0, json.dumps({"items": [{"status": {"active": a}} for a in self.build_jobs]})
        if "get namespaces" in joined:
            return 0, json.dumps({"items": [{"metadata": {"name": n}} for n in self.namespaces]})
        if "jsonpath" in joined:
            return 0, self.images
        return 0, ""

    def mutating(self):
        return [c for c in self.calls if "garbage-collect" in c or "rmi" in c]


class PruneTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pvc = Path(self._tmp.name) / "pvc-1_kube-system_registry-data"
        self.repos = self.pvc / "docker/registry/v2/repositories"
        self.out = []

    def add_tags(self, repo, count, digests=None):
        digests = digests or {}
        for i in range(count):
            d = self.repos / repo / "_manifests/tags" / f"t{i:02d}"
            (d / "current").mkdir(parents=True)
            (d / "current" / "link").write_text(digests.get(i, "sha256:" + f"{i:064x}"))
            os.utime(d, (1000 + i, 1000 + i))

    def tags(self, repo):
        return sorted(p.name for p in (self.repos / repo / "_manifests/tags").iterdir())

    def run_prune(self, kube, *extra, euid=0):
        args = prune.parse_args(["--pvc-glob", str(self.pvc), *extra])
        rc = prune.run_prune(args, runner=kube, out=self.out.append, geteuid=lambda: euid)
        return rc

    def test_active_build_job_skips(self):
        self.add_tags("nexus-ui2-service", 8)
        kube = FakeKube(build_jobs=[1])
        self.assertEqual(self.run_prune(kube), 0)
        self.assertEqual(self.out, ["REGISTRY PRUNE: SKIPPED reason=active_build_or_preview"])
        self.assertEqual(len(self.tags("nexus-ui2-service")), 8)
        self.assertEqual(kube.mutating(), [])

    def test_preview_namespace_skips_but_golden_does_not(self):
        self.add_tags("nexus-ui2-service", 8)
        kube = FakeKube(namespaces=["ui2-preview-golden"])
        self.assertEqual(self.run_prune(kube, "--skip-crictl"), 0)
        self.assertIn("PASS", self.out[-1])
        self.out.clear()
        kube = FakeKube(namespaces=["ui2-preview-g1823"])
        self.assertEqual(self.run_prune(kube), 0)
        self.assertEqual(self.out, ["REGISTRY PRUNE: SKIPPED reason=active_build_or_preview"])
        self.assertEqual(kube.mutating(), [])

    def test_kubectl_failure_fails_closed(self):
        self.add_tags("nexus-ui2-service", 8)
        kube = FakeKube(fail=lambda c: "jsonpath" in " ".join(c))
        self.assertEqual(self.run_prune(kube), 1)
        self.assertIn("FAIL", self.out[-1])
        self.assertEqual(len(self.tags("nexus-ui2-service")), 8)
        self.assertEqual(kube.mutating(), [])
        kube = FakeKube(fail=lambda c: "namespaces" in " ".join(c))
        self.assertEqual(self.run_prune(kube), 1)
        self.assertEqual(len(self.tags("nexus-ui2-service")), 8)

    def test_live_digest_and_tag_are_preserved(self):
        self.add_tags("nexus-ui2-service", 10, digests={0: DIGEST_OLD})
        images = f"registry.invalid:5000/nexus-ui2-service@{DIGEST_OLD} registry.invalid:5000/nexus-ui2-service:t01"
        self.assertEqual(self.run_prune(FakeKube(images=images), "--skip-crictl"), 0)
        self.assertEqual(self.tags("nexus-ui2-service"),
                         ["t00", "t01", "t05", "t06", "t07", "t08", "t09"])

    def test_newest_n_kept_per_repo_and_diag_kept_all(self):
        self.add_tags("nexus-ui2-service", 9)
        self.add_tags("nexus-ui2-test-runner", 6)
        self.add_tags("nexus-ui2-diag", 30)
        self.add_tags("nexus-ui2-other", 7)
        self.assertEqual(self.run_prune(FakeKube(), "--skip-crictl"), 0)
        self.assertEqual(self.tags("nexus-ui2-service"), ["t04", "t05", "t06", "t07", "t08"])
        self.assertEqual(self.tags("nexus-ui2-test-runner"), ["t04", "t05"])
        self.assertEqual(len(self.tags("nexus-ui2-diag")), 30)
        self.assertEqual(self.tags("nexus-ui2-other"), ["t02", "t03", "t04", "t05", "t06"])
        self.assertIn("repo=nexus-ui2-service kept_tags=5 removed_tags=4", self.out)

    def test_dry_run_deletes_nothing(self):
        self.add_tags("nexus-ui2-service", 9)
        kube = FakeKube()
        self.assertEqual(self.run_prune(kube, "--dry-run"), 0)
        self.assertEqual(len(self.tags("nexus-ui2-service")), 9)
        self.assertEqual(kube.mutating(), [])
        self.assertIn("repo=nexus-ui2-service kept_tags=5 removed_tags=4", self.out)

    def test_live_run_invokes_gc_and_crictl(self):
        self.add_tags("nexus-ui2-service", 9)
        kube = FakeKube()
        self.assertEqual(self.run_prune(kube, euid=1000), 0)
        gc = ["kubectl", "-n", "kube-system", "exec", "deploy/registry", "--", "/bin/registry",
              "garbage-collect", "--delete-untagged", "/etc/distribution/config.yml"]
        self.assertIn(gc, kube.calls)
        self.assertIn(["sudo", "-n", "crictl", "rmi", "--prune"], kube.calls)
        self.assertTrue(self.out[-1].startswith("REGISTRY PRUNE: PASS"))
        kube = FakeKube()
        self.run_prune(kube, euid=0)
        self.assertIn(["crictl", "rmi", "--prune"], kube.calls)

    def test_gc_failure_fails(self):
        self.add_tags("nexus-ui2-service", 9)
        kube = FakeKube(fail=lambda c: "garbage-collect" in c)
        self.assertEqual(self.run_prune(kube), 1)
        self.assertIn("FAIL", self.out[-1])


if __name__ == "__main__":
    unittest.main()
