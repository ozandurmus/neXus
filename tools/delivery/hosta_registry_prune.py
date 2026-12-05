#!/usr/bin/env python3
"""Nightly HOST-A local registry and containerd prune (idempotent, fail-closed).

Keeps the newest N tags per repository plus every tag or digest still referenced by a live workload, removes older
tag directories from the registry volume, then runs the registry garbage collector and `crictl rmi --prune`.
Output is limited to repository names, counts, timings and one PASS/SKIPPED/FAIL verdict line.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

BUILD_NAMESPACE = "ui2-build"
GOLDEN_NAMESPACE = "ui2-preview-golden"
PREVIEW_PREFIX = "ui2-preview-"
GC_COMMAND = [
    "kubectl", "-n", "kube-system", "exec", "deploy/registry", "--",
    "/bin/registry", "garbage-collect", "--delete-untagged", "/etc/distribution/config.yml",
]
DEFAULT_KEEP: Dict[str, Optional[int]] = {
    "nexus-ui2-diag": None,  # keep all
    "nexus-ui2-test-runner": 2,
    "nexus-ui2-service": 5,
    "nexus-ui2-e2e": 5,
    "nexus-ui2-build-cache": 20,
}
DEFAULT_OTHER_KEEP = 5
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")

Runner = Callable[[Sequence[str]], Tuple[int, str]]


class PruneError(Exception):
    """Raised for any condition that must stop the run with a FAIL verdict."""


def default_runner(cmd: Sequence[str]) -> Tuple[int, str]:
    try:
        proc = subprocess.run(list(cmd), capture_output=True, text=True, timeout=3600, check=False)
    except (OSError, subprocess.SubprocessError):
        return 127, ""
    return proc.returncode, proc.stdout


def _kubectl_json(runner: Runner, args: Sequence[str]) -> dict:
    rc, out = runner(["kubectl", *args, "-o", "json"])
    if rc != 0:
        raise PruneError("kubectl_failed")
    try:
        data = json.loads(out)
    except ValueError as exc:
        raise PruneError("kubectl_unparseable") from exc
    if not isinstance(data, dict):
        raise PruneError("kubectl_unparseable")
    return data


def active_work(runner: Runner) -> bool:
    """True when a build or preview is in flight. Any kubectl problem raises PruneError (fail closed)."""
    for pod in _kubectl_json(runner, ["-n", BUILD_NAMESPACE, "get", "pods"]).get("items", []):
        if (pod.get("status") or {}).get("phase") in ("Running", "Pending"):
            return True
    for job in _kubectl_json(runner, ["-n", BUILD_NAMESPACE, "get", "jobs"]).get("items", []):
        if int((job.get("status") or {}).get("active") or 0) > 0:
            return True
    for ns in _kubectl_json(runner, ["get", "namespaces"]).get("items", []):
        name = (ns.get("metadata") or {}).get("name", "")
        if name.startswith(PREVIEW_PREFIX) and name != GOLDEN_NAMESPACE:
            return True
    return False


def live_references(runner: Runner) -> Tuple[Set[str], Set[str]]:
    """Return (tags, digests) referenced by any live workload. kubectl failure raises PruneError."""
    rc, out = runner([
        "kubectl", "get", "pods,deployments,statefulsets,daemonsets,cronjobs,jobs", "-A",
        "-o", "jsonpath={..image}",
    ])
    if rc != 0:
        raise PruneError("kubectl_failed")
    tags: Set[str] = set()
    digests: Set[str] = set()
    for ref in out.split():
        digests.update(DIGEST_RE.findall(ref))
        base = ref.split("@", 1)[0]
        last = base.rsplit("/", 1)[-1]
        if ":" in last:
            tags.add(last.split(":", 1)[1])
    return tags, digests


def keep_count(repo: str, policy: Dict[str, Optional[int]], other: int) -> Optional[int]:
    return policy[repo] if repo in policy else other


def _read_digest(tag_dir: str) -> str:
    try:
        with open(os.path.join(tag_dir, "current", "link"), encoding="ascii") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def plan_repo(repo_dir: str, keep_n: Optional[int], live_tags: Set[str], live_digests: Set[str]) -> Tuple[List[str], List[str]]:
    """Return (kept_tags, removed_tags) for one repository directory."""
    tags_dir = os.path.join(repo_dir, "_manifests", "tags")
    try:
        names = [n for n in os.listdir(tags_dir) if os.path.isdir(os.path.join(tags_dir, n))]
    except OSError:
        return [], []
    if keep_n is None:
        return sorted(names), []
    names.sort(key=lambda n: (os.stat(os.path.join(tags_dir, n)).st_mtime, n), reverse=True)
    kept: List[str] = []
    removed: List[str] = []
    for index, name in enumerate(names):
        digest = _read_digest(os.path.join(tags_dir, name))
        if index < keep_n or name in live_tags or (digest and digest in live_digests):
            kept.append(name)
        else:
            removed.append(name)
    return kept, removed


def find_registry_root(pvc_glob: str) -> str:
    matches = sorted(glob.glob(pvc_glob))
    if len(matches) != 1:
        raise PruneError("registry_volume_not_unique")
    root = os.path.join(matches[0], "docker", "registry", "v2", "repositories")
    if not os.path.isdir(root):
        raise PruneError("registry_volume_unreadable")
    return root


def run_prune(args: argparse.Namespace, runner: Runner = default_runner, out=print, geteuid=os.geteuid) -> int:
    started = time.monotonic()
    try:
        if active_work(runner):
            out("REGISTRY PRUNE: SKIPPED reason=active_build_or_preview")
            return 0
        live_tags, live_digests = live_references(runner)
        root = find_registry_root(args.pvc_glob)
        policy = dict(DEFAULT_KEEP)
        policy.update(args.keep)
        plans: Dict[str, Tuple[List[str], List[str]]] = {}
        for repo in sorted(os.listdir(root)):
            if os.path.isdir(os.path.join(root, repo, "_manifests", "tags")):
                plans[repo] = plan_repo(os.path.join(root, repo), keep_count(repo, policy, args.other_keep),
                                        live_tags, live_digests)
        for repo, (kept, removed) in plans.items():
            out(f"repo={repo} kept_tags={len(kept)} removed_tags={len(removed)}")
        if args.dry_run:
            out(f"REGISTRY PRUNE: PASS dry_run=true elapsed_s={time.monotonic() - started:.1f}")
            return 0
        for repo, (_kept, removed) in plans.items():
            for tag in removed:
                shutil.rmtree(os.path.join(root, repo, "_manifests", "tags", tag))
        rc, _ = runner(GC_COMMAND)
        if rc != 0:
            raise PruneError("registry_gc_failed")
        out(f"TIMING registry_gc {time.monotonic() - started:.1f}")
        if not args.skip_crictl:
            cmd = ["crictl", "rmi", "--prune"]
            if geteuid() != 0:
                cmd = ["sudo", "-n", *cmd]
            rc, _ = runner(cmd)
            if rc != 0:
                raise PruneError("crictl_prune_failed")
        out(f"REGISTRY PRUNE: PASS elapsed_s={time.monotonic() - started:.1f}")
        return 0
    except (PruneError, OSError) as exc:
        reason = str(exc) if isinstance(exc, PruneError) else "filesystem_error"
        out(f"REGISTRY PRUNE: FAIL reason={reason}")
        return 1


def _keep_arg(value: str) -> Tuple[str, Optional[int]]:
    repo, _, count = value.partition("=")
    if not repo or not count:
        raise argparse.ArgumentTypeError("expected REPO=N or REPO=all")
    if count == "all":
        return repo, None
    if not count.isdigit():
        raise argparse.ArgumentTypeError("expected REPO=N or REPO=all")
    return repo, int(count)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pvc-glob", required=True, help="glob matching exactly one registry-data volume directory")
    parser.add_argument("--dry-run", action="store_true", help="print the plan, delete nothing, skip GC and crictl")
    parser.add_argument("--skip-crictl", action="store_true")
    parser.add_argument("--keep", action="append", type=_keep_arg, default=[], metavar="REPO=N|all",
                        help="override the retention of one repository")
    parser.add_argument("--other-keep", type=int, default=DEFAULT_OTHER_KEEP,
                        help="newest tags kept for repositories without an explicit policy")
    args = parser.parse_args(argv)
    args.keep = dict(args.keep)
    return args


def main(argv: Optional[Sequence[str]] = None) -> int:
    return run_prune(parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
