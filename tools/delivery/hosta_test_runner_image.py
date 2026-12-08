#!/usr/bin/env python3
"""Build the ui2-test runner image once, through the existing kaniko path; host-side only.

docs/design/HOSTA_TEST_NAMESPACE_2026_11_24.md (DRAFT). One Kaniko Job in ui2-build from the deploy's own context claim
and the host's own build-job template (proxy, corporate CA, tolerations) -- the same mechanics as
hosta_script_exec_image.py -- building ui2/Containerfile.test-runner (JDK 21, Node.js 22, Python 3.12 with
requirements-dev.txt, the Gradle distribution, a read-only Gradle dependency cache and the frontend node_modules). Pushed as nexus-ui2-test-runner:<commit12>; prints
the pushed reference by digest. With --record it also writes that reference to ~/.config/nexus/test-runner-image, the
one file hosta_test_run_remote.py reads. Not part of any deploy: the PO session runs it when a run answers IMAGE_STALE
(a dependency file changed) or the base image is refreshed.

  hosta_test_runner_image.py build --commit <sha of the loaded build context> [--record]
  hosta_test_runner_image.py lane-build --key <dependency fingerprint key> --commit <sha> --repo <git dir> --timeout <s>

`lane-build` (ship failure class 41): the image for a LANE tree whose own dependency files differ from the main image. It
never touches the deploy's shared build context claim: the lane's ui2/ and requirements-dev.txt (git archive of --commit)
plus the host-supplied ui2/.gradle-home and ui2/.ca and the build recipe of THIS checkout (the deployed main) are streamed
into a claim of its own, built in its own kaniko Job into a separate repository (nexus-ui2-test-runner-lane, so the nightly
prune of the main runner repository never counts it), and claim, loader and Job are deleted on every path out. It prints the
pushed reference by digest and is never recorded: hosta_test_run_remote.py caches it by key.
"""
import argparse
import io
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "e2e"))
import hosta_e2e_image as builds  # noqa: E402 -- same namespace, same Job/digest mechanics as the e2e runner

NAME = "ui2-test-runner-image-build"
REGISTRY = "registry.kube-system.svc.cluster.local"
REPOSITORY = REGISTRY + "/nexus-ui2-test-runner"
CONTAINERFILE = "/workspace/ui2/Containerfile.test-runner"
RECORD = Path.home() / ".config" / "nexus" / "test-runner-image"
# The deploy's context loader carries only ui2/, project/ and docs/ (deploy/ui2-image-build/run_build.sh). The
# Containerfile also copies these two files, so they are streamed in from this checkout (2026-11-25: first build failed
# with "lstat /workspace/tools/delivery/test_runner_seed.init.gradle.kts").
REPO = Path(__file__).resolve().parents[2]
# requirements-dev.txt (PO 2026-12-03) is the Python phases' dependency list: the image's venv is built from it and it is
# part of the seed fingerprint, so a change of it answers IMAGE_STALE until the image is rebuilt.
RUNNER_FILES = ("tools/delivery/test_runner_seed.init.gradle.kts", "tools/delivery/test_runner_pod.sh",
                "tools/delivery/test_runner_tooling.sh", "requirements-dev.txt")
LOADER = "ui2-build-context-loader"
CACHE_REPO = REGISTRY + "/nexus-ui2-build-cache"
# The seed resolves every dependency and runs npm ci: more memory than the side images.
RESOURCES = {"requests": {"cpu": "500m", "memory": "2Gi"}, "limits": {"cpu": "3", "memory": "6Gi"}}
BUILD_POLL_S = 5
DEADLINE_S = 3600
# Ship failure class 41: lane test images. Own repository (the prune keeps the newest tags of EVERY other repository, and
# only two of the main runner repository), own claim/loader/Job names per dependency key, never the deploy's claim.
LANE_REPOSITORY = REGISTRY + "/nexus-ui2-test-runner-lane"
LANE_KEY = re.compile(r"[a-f0-9]{64}")
LANE_NAME_LEN = 12
LANE_CLAIM_SIZE = "1Gi"
LANE_LOADER_MANIFEST = Path("deploy") / "ui2-image-build" / "20-context-loader.yaml"
CONTAINERFILE_REPO_PATH = "ui2/Containerfile.test-runner"
# From the host-supplied part of the deployed checkout, not from the lane: the Gradle wrapper distribution (untracked,
# HOST_A_RUNBOOK) and the optional corporate CA anchors.
LANE_HOST_DIRS = ("ui2/.gradle-home", "ui2/.ca")
OWNED = ("--dockerfile=", "--destination=", "--digest-file=", "--cache=", "--cache-ttl=", "--target=",
         "--build-arg=", "--insecure-registry=", "--skip-tls-verify-registry=", "--image-download-retry=")


def builder_args(template_args, commit, destination=None):
    if not re.fullmatch(r"[a-f0-9]{40}", commit or ""):
        raise ValueError("invalid commit")
    args = [a for a in template_args if not a.startswith(OWNED)]
    if not any(a.startswith("--cache-repo=") for a in args):
        args.append("--cache-repo=" + CACHE_REPO)
    return args + [
        "--dockerfile=" + CONTAINERFILE,
        "--destination=" + (destination or REPOSITORY + ":" + commit[:12]),
        # Kaniko RUN steps see the build proxy only through the predefined proxy build args (2026-11-21).
        "--build-arg=HTTP_PROXY", "--build-arg=HTTPS_PROXY", "--build-arg=NO_PROXY",
        "--insecure-registry=" + REGISTRY,
        "--skip-tls-verify-registry=" + REGISTRY,
        "--cache=true",
        "--cache-ttl=336h",
        "--image-download-retry=5",
        "--digest-file=/dev/termination-log",
    ]


def job_for(template, commit, name=NAME, destination=None, claim=None, deadline_s=DEADLINE_S):
    job = json.loads(json.dumps(template))
    job["metadata"] = dict(name=name, namespace="ui2-build", annotations={"nexus/commit": commit})
    job["spec"]["activeDeadlineSeconds"] = int(deadline_s)
    job["spec"]["backoffLimit"] = 0
    pod = job["spec"]["template"]
    pod["metadata"] = dict(labels={"app.kubernetes.io/part-of": "nexus-ui2",
                                   "app.kubernetes.io/component": "test-runner-image-build"})
    if claim:
        volumes = [v for v in pod["spec"].get("volumes", []) if v.get("name") == "context"]
        if len(volumes) != 1 or "persistentVolumeClaim" not in volumes[0]:
            raise ValueError("build template has no context claim")
        volumes[0]["persistentVolumeClaim"] = {"claimName": claim}
    builder = pod["spec"]["containers"][0]
    builder["args"] = builder_args(builder.get("args", []), commit, destination)
    builder["resources"] = RESOURCES
    builder["terminationMessagePath"] = "/dev/termination-log"
    builder["terminationMessagePolicy"] = "File"
    builder["env"] = [e for e in builder.get("env", []) if e["name"] != "UI2_IMAGE_TAG"] + [
        dict(name="UI2_IMAGE_TAG", value=commit[:12])]
    return job


def runner_files_tar(root=REPO, names=RUNNER_FILES):
    """The two non-ui2 files the Containerfile copies, as a tar stream with their repository paths."""
    import tarfile
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name in names:
            tar.add(str(root / name), arcname=name, recursive=False)
    return buffer.getvalue()


def checkout_commit(root=REPO):
    return subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True,
                          timeout=30, check=True).stdout.strip()


def load_runner_files(commit, root=REPO, run=subprocess.run):
    """Put the runner files into the loaded context, from a checkout at the same commit only."""
    if checkout_commit(root) != commit:
        raise ValueError("this checkout is another commit than the loaded build context")
    # The loader pod exists only while run_build.sh loads a context; open and close it the same way it does.
    manifest = str(root / "deploy" / "ui2-image-build" / "20-context-loader.yaml")
    steps = [
        (["kubectl", "apply", "-f", manifest], None),
        (["kubectl", "wait", "--for=condition=Ready", "pod/" + LOADER, "-n", "ui2-build", "--timeout=60s"], None),
        (["kubectl", "-n", "ui2-build", "exec", "-i", LOADER, "--", "sh", "-c",
          "mkdir -p /workspace/tools/delivery && tar -xf - -C /workspace && chmod -R a+rX /workspace/tools "
          "&& chmod a+r /workspace/requirements-dev.txt"],
         runner_files_tar(root)),
    ]
    try:
        for argv, data in steps:
            result = run(argv, input=data, capture_output=True, timeout=120)
            if result.returncode:
                raise RuntimeError("could not load the runner files into the build context")
    finally:
        run(["kubectl", "delete", "-f", manifest, "--grace-period=1", "--ignore-not-found"], input=None,
            capture_output=True, timeout=120)


def build(commit, sleep=time.sleep, monotonic=time.monotonic, load=load_runner_files):
    context = json.loads(builds.kubectl("get", "configmap", "ui2-build-config", "-o", "json"))["data"]
    if context.get("commit") != commit:
        raise ValueError("the loaded build context is another commit")
    load(commit)
    template = json.loads(builds.kubectl("create", "--dry-run=client", "-f", str(Path.home() / "build-job-proxy.yaml"),
                                         "-o", "json"))
    builds.kubectl("delete", "job", NAME, "--ignore-not-found", "--wait=true")
    builds.kubectl("create", "-f", "-", input=json.dumps(job_for(template, commit)))
    return wait_for_digest(NAME, commit, REPOSITORY, DEADLINE_S, sleep, monotonic)


def wait_for_digest(name, commit, repository, limit_s, sleep=time.sleep, monotonic=time.monotonic):
    """The pushed reference by digest of the Job `name`, polled until `limit_s`; RuntimeError when it failed, was replaced
    or ran out of time."""
    deadline = monotonic() + limit_s
    while monotonic() < deadline:
        current = json.loads(builds.kubectl("get", "job", name, "-o", "json"))
        if not builds.matching(current, commit) or "Failed" in builds.conditions(current):
            raise RuntimeError("test-runner image build failed or was replaced")
        if "Complete" in builds.conditions(current):
            digest = builds.job_digest(current, name)
            if digest:
                return repository + "@" + digest
        sleep(BUILD_POLL_S)
    raise RuntimeError("test-runner image build timed out")


# ------------------------------------------------------------------------------------ lane images (failure class 41)

def lane_names(key):
    """(claim, loader pod, build Job, image tag) of one dependency key; all derived, so a leftover of a killed build is
    found and removed by the next build of the same key."""
    if not LANE_KEY.fullmatch(key or ""):
        raise ValueError("invalid lane key")
    short = key[:LANE_NAME_LEN]
    return "ui2-lane-ctx-" + short, "ui2-lane-loader-" + short, "ui2-lane-image-" + short, "lane-" + key[:24]


def lane_claim(claim):
    return {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": claim, "namespace": "ui2-build",
                         "labels": {"app.kubernetes.io/part-of": "nexus-ui2",
                                    "app.kubernetes.io/component": "lane-image-build"}},
            "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": LANE_CLAIM_SIZE}}}}


def lane_loader(template, loader, claim):
    """The deploy's context-loader pod, renamed and pointed at the lane's own claim."""
    pod = json.loads(json.dumps(template))
    if pod.get("kind") != "Pod" or pod.get("metadata", {}).get("namespace") != "ui2-build":
        raise ValueError("loader template")
    pod["metadata"]["name"] = loader
    volumes = [v for v in pod["spec"].get("volumes", []) if v.get("name") == "context"]
    if len(volumes) != 1 or "persistentVolumeClaim" not in volumes[0]:
        raise ValueError("loader template has no context claim")
    volumes[0]["persistentVolumeClaim"] = {"claimName": claim}
    return pod


def _add(out, info, data=None):
    out.addfile(info, io.BytesIO(data) if data is not None else None)


def lane_context_tar(repo, commit, path, checkout=REPO, run=subprocess.run):
    """Write the lane's build context to `path`: the lane's ui2/ and requirements-dev.txt from `repo` at `commit`, then
    (never replaced by the lane) the host-supplied directories and the build recipe from `checkout`. A name the recipe
    supplies is dropped from the lane's part first."""
    recipe = {name: (checkout / name).read_bytes() for name in RUNNER_FILES if name != "requirements-dev.txt"}
    recipe[CONTAINERFILE_REPO_PATH] = (checkout / CONTAINERFILE_REPO_PATH).read_bytes()
    archive = run(["git", "-C", str(repo), "archive", "--format=tar", commit, "--", "ui2", "requirements-dev.txt"],
                  capture_output=True, timeout=300)
    if archive.returncode:
        raise RuntimeError("could not archive the lane's dependency source")
    host_dirs = [d for d in LANE_HOST_DIRS if (checkout / d).is_dir()]
    with tarfile.open(path, "w") as out, tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as lane:
        for member in lane:
            name = member.name.rstrip("/")
            if name in recipe or any(name == d or name.startswith(d + "/") for d in host_dirs):
                continue
            _add(out, member, lane.extractfile(member).read() if member.isreg() else None)
        for name, data in recipe.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            _add(out, info, data)
        for directory in host_dirs:
            out.add(str(checkout / directory), arcname=directory, recursive=True)


def _cleanup_lane(claim, loader, job):
    """Best effort, bounded by kubectl's own limits: Job first (it holds the claim), then loader, then the claim."""
    for argv in (("delete", "job", job, "--ignore-not-found", "--wait=true", "--cascade=foreground"),
                 ("delete", "pod", loader, "--ignore-not-found", "--wait=true", "--grace-period=1"),
                 ("delete", "pvc", claim, "--ignore-not-found", "--wait=false")):
        try:
            builds.kubectl(*argv)
        except (OSError, RuntimeError, subprocess.SubprocessError):
            pass


# The loader does not own the mount root, so the permission fix names only what tar extracted (never /workspace itself).
LANE_LOAD_COMMAND = "tar -xf - -C /workspace && find /workspace -mindepth 1 -exec chmod a+rX {} +"
LANE_LOAD_STDERR_BYTES = 1024


def lane_build(key, commit, repo, timeout_s, checkout=REPO, sleep=time.sleep, monotonic=time.monotonic):
    """Build the lane test image of one dependency key; returns its reference by digest. Bounded by `timeout_s` (at most
    DEADLINE_S) for the whole of claim, stream and build. Every object it made is deleted on every path out."""
    if not re.fullmatch(r"[a-f0-9]{40}", commit or ""):
        raise ValueError("invalid commit")
    claim, loader, job, tag = lane_names(key)
    limit = min(int(timeout_s), DEADLINE_S)
    if limit < 60:
        raise ValueError("no time to build")
    started = monotonic()
    loader_template = json.loads(builds.kubectl("create", "--dry-run=client", "-f", str(checkout / LANE_LOADER_MANIFEST),
                                                "-o", "json"))
    build_template = json.loads(builds.kubectl("create", "--dry-run=client", "-f",
                                               str(Path.home() / "build-job-proxy.yaml"), "-o", "json"))
    _cleanup_lane(claim, loader, job)
    try:
        builds.kubectl("create", "-f", "-", input=json.dumps(lane_claim(claim)))
        builds.kubectl("create", "-f", "-", input=json.dumps(lane_loader(loader_template, loader, claim)))
        builds.kubectl("wait", "--for=condition=Ready", "pod/" + loader, "--timeout=120s")
        with tempfile.TemporaryDirectory(prefix="nexus-lane-context-") as work:
            context = Path(work) / "context.tar"
            lane_context_tar(repo, commit, context, checkout)
            with open(context, "rb") as stream:
                done = subprocess.run(["kubectl", "-n", "ui2-build", "exec", "-i", loader, "--", "sh", "-c",
                                       LANE_LOAD_COMMAND],
                                      stdin=stream, capture_output=True, timeout=max(60, limit - (monotonic() - started)))
            if done.returncode:
                # Repository source only passes through this pod, so the bounded stderr tail is safe to carry along.
                reason = (done.stderr or b"")[-LANE_LOAD_STDERR_BYTES:].decode("utf-8", "replace").strip()
                raise RuntimeError("could not load the lane context" + (": " + reason if reason else ""))
        builds.kubectl("delete", "pod", loader, "--ignore-not-found", "--wait=true", "--grace-period=1")
        left = limit - (monotonic() - started)
        if left < 60:
            raise RuntimeError("test-runner image build timed out")
        builds.kubectl("create", "-f", "-", input=json.dumps(
            job_for(build_template, commit, name=job, destination=LANE_REPOSITORY + ":" + tag, claim=claim,
                    deadline_s=int(left))))
        return wait_for_digest(job, commit, LANE_REPOSITORY, left, sleep, monotonic)
    finally:
        _cleanup_lane(claim, loader, job)


def record(reference, path=RECORD):
    if not re.fullmatch(re.escape(REPOSITORY) + r"@sha256:[a-f0-9]{64}", reference):
        raise ValueError("not an image reference by digest")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(reference + "\n")
    temporary.replace(path)


class _Terminated(BaseException):
    """SIGTERM from the host side's bound: unwind through the cleanup in lane_build()'s finally."""


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("action", choices=("build", "lane-build"))
    p.add_argument("--commit", required=True)
    p.add_argument("--record", action="store_true", help="write the reference to " + str(RECORD))
    p.add_argument("--key", help="lane-build: the dependency fingerprint key (64 hex)")
    p.add_argument("--repo", type=Path, help="lane-build: a git directory that has --commit")
    p.add_argument("--timeout", type=int, default=1200, help="lane-build: whole-build bound in seconds")
    args = p.parse_args()

    def terminated(signum, frame):
        raise _Terminated()
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, terminated)
    try:
        if args.action == "lane-build":
            if args.repo is None or args.key is None:
                raise ValueError("lane-build needs --key and --repo")
            print(lane_build(args.key, args.commit, args.repo, args.timeout))
            sys.exit(0)
        reference = build(args.commit)
        if args.record:
            record(reference)
        print(reference)
    except _Terminated:
        sys.exit("TEST RUNNER IMAGE: build cancelled")
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError, tarfile.TarError):
        sys.exit("TEST RUNNER IMAGE: build failed or unavailable; details withheld "
                 "(kubectl -n ui2-build logs job/" + NAME + ")")
