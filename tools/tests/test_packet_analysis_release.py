"""Release tooling for the self-owned packet_analysis module (V154); offline, no host or cluster access.

The 2026-10-05 ownership incident: a release path that moves claims can stall the job pipeline silently. The
packet_analysis module owns itself with no fallback, so every path here must keep it self-owned and must never
hand packet_analysis_run jobs to the general worker, which has no engine.
"""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/delivery'))
sys.path.insert(0, str(ROOT / 'tools/e2e'))
import module_deploy as deploy
import release_snapshot as snapshot
import hosta_preview_e2e as preview

IMAGE = 'registry.example.invalid/image@sha256:' + 'a' * 64
OLD = 'registry.example.invalid/image@sha256:' + 'b' * 64
# A rollback target that differs from the running digest (OLD); a rollback to the running digest is skipped (G2119).
PREVIOUS = 'registry.example.invalid/image@sha256:' + 'c' * 64


def test_the_module_is_a_closed_release_target_with_its_own_role():
    assert deploy.validate_targets('packet-analysis') == ['packet-analysis']
    assert deploy.TARGETS['packet-analysis'] == 'packet-analysis'
    assert deploy.ROLES['packet-analysis'] == 'packet_analysis'
    assert deploy.NEVER_GENERAL == ('packet_analysis', 'change')
    manifest = next(d for d in yaml.safe_load_all((ROOT / 'deploy/ui2/58-packet-analysis-deployment.yaml').read_text())
                    if d['kind'] == 'Deployment')
    container, = manifest['spec']['template']['spec']['containers']
    assert manifest['metadata']['name'] == 'ui2-packet-analysis'
    assert container['name'] == deploy.TARGETS['packet-analysis'], 'kubectl set image addresses the container by name'
    assert manifest['spec']['template']['metadata']['labels']['app.kubernetes.io/component'] == 'packet-analysis'


def test_the_drain_barrier_covers_only_packet_analysis_jobs(monkeypatch):
    queries = []
    monkeypatch.setattr(deploy, 'query', lambda sql: queries.append(sql) or 't')
    assert deploy.barrier('packet-analysis', 4)
    barrier = queries[-1]
    assert "ui2_job_module(j.capability_id)='packet_analysis'" in barrier
    assert "effective_owner='general'" not in barrier
    assert "where module='packet_analysis'" in barrier
    monkeypatch.setattr(deploy, 'query', lambda sql: queries.append(sql) or '7')
    assert deploy.request_drain('packet-analysis', 'synthetic-snapshot') == 7
    assert "where module='packet_analysis'" in queries[-1]


def test_no_path_hands_packet_analysis_to_the_general_worker(monkeypatch):
    queries = []
    monkeypatch.setattr(deploy, 'query', lambda sql: queries.append(sql) or 'packet_analysis')
    with pytest.raises(deploy.Blocked, match='never handed to the general worker'):
        deploy.reset_to_general('synthetic-snapshot', 'packet_analysis', 1)
    assert not queries


def test_first_release_applies_the_claim_and_manifest_and_keeps_ownership(monkeypatch):
    events = []
    def run(*args, input=None, timeout=660):
        events.append((args, input))
        if 'secret' in args:
            return deploy.PACKET_ANALYSIS_DB_SECRET
        if args[:5] == ('kubectl', '-n', 'ui2', 'get', 'deployment') and 'ui2-packet-analysis' in args:
            return ''
        if 'pods' in args:
            return json.dumps({'items': []})
        return ''
    monkeypatch.setattr(deploy, 'run', run)
    queries = []
    monkeypatch.setattr(deploy, 'query', lambda sql: queries.append(sql) or ('7' if 'returning drain_generation' in sql else 't'))
    monkeypatch.setattr(deploy, 'module_e2e', lambda commit=None: events.append((('e2e',), None)))
    deploy.replace('packet-analysis', IMAGE, 'synthetic-snapshot', 20)
    applied = [payload for args, payload in events if 'apply' in args]
    assert applied[0] == (ROOT / 'deploy/ui2/36-packet-analysis-pvc.yaml').read_text()
    assert 'kind: PriorityClass' in applied[1] and IMAGE in applied[1]
    assert applied[1].count('image: ') == 1
    assert any(args[-1] == 'packet-analysis=' + IMAGE for args, _ in events if 'set' in args)
    assert any('rollout' in args and 'deployment/ui2-packet-analysis' in args for args, _ in events)
    assert not any("effective_owner='general'" in sql for sql in queries)
    assert any("owner_instance is not null" in sql and "where module='packet_analysis'" in sql for sql in queries)


def test_first_release_does_not_wait_for_its_own_new_pod_to_stop(monkeypatch):
    # 2026-10-16: the first release created the deployment with the candidate image, then drained the module and
    # waited 900 s for that same new pod to disappear: "old owner did not stop; drain retained".
    events = []
    def run(*args, input=None, timeout=660):
        events.append((args, input))
        if 'secret' in args:
            return deploy.PACKET_ANALYSIS_DB_SECRET
        if args[:5] == ('kubectl', '-n', 'ui2', 'get', 'deployment') and 'ui2-packet-analysis' in args:
            return ''
        if 'pods' in args:
            return json.dumps({'items': [{'metadata': {'uid': 'new-pod-from-first-apply'}}]})
        return ''
    monkeypatch.setattr(deploy, 'run', run)
    queries = []
    monkeypatch.setattr(deploy, 'query', lambda sql: queries.append(sql) or ('7' if 'returning drain_generation' in sql else 't'))
    monkeypatch.setattr(deploy, 'module_e2e', lambda commit=None: None)
    monkeypatch.setattr(deploy.time, 'sleep', lambda seconds: (_ for _ in ()).throw(AssertionError('waited for a pod')))
    deploy.replace('packet-analysis', IMAGE, 'synthetic-snapshot', 20)
    assert not any('drain_requested=true' in sql.replace(' ', '') for sql in queries), 'no old owner, no drain'
    assert any("owner_instance is not null" in sql and "where module='packet_analysis'" in sql for sql in queries)


def test_a_failed_release_never_resets_the_module_to_general(monkeypatch):
    events = []
    def run(*args, input=None, timeout=660):
        events.append(args)
        if 'secret' in args:
            return deploy.PACKET_ANALYSIS_DB_SECRET
        if 'get' in args and 'deployment' in args:
            return json.dumps({'spec': {'template': {'spec': {'containers': [{'image': OLD}]}}}})
        if 'pods' in args:
            return json.dumps({'items': []})
        return ''
    monkeypatch.setattr(deploy, 'run', run)
    monkeypatch.setattr(deploy, 'kubectl_diff', lambda manifest: False)
    queries = []
    monkeypatch.setattr(deploy, 'query', lambda sql: queries.append(sql) or ('7' if 'returning drain_generation' in sql else 't'))
    monkeypatch.setattr(deploy, 'module_e2e', lambda commit=None: (_ for _ in ()).throw(deploy.Blocked('masked e2e failed')))
    with pytest.raises(deploy.Blocked, match='masked e2e'):
        deploy.replace('packet-analysis', IMAGE, 'synthetic-snapshot', 20)
    assert not any("effective_owner='general'" in sql for sql in queries)
    assert not any('--replicas=0' in args for args in events), 'the module keeps its pod; its jobs never move'


def existing_deployment_cluster(monkeypatch, differs=True):
    """An already-released analysis deployment: records kubectl calls, drain queries and the diff checks."""
    events, queries, diffs = [], [], []
    def run(*args, input=None, timeout=660):
        events.append((args, input))
        if 'secret' in args:
            return deploy.PACKET_ANALYSIS_DB_SECRET
        if args[:5] == ('kubectl', '-n', 'ui2', 'get', 'deployment') and 'ui2-packet-analysis' in args:
            return json.dumps({'spec': {'template': {'spec': {'containers': [{'image': OLD}]}}}})
        if 'pods' in args:
            return json.dumps({'items': []})
        return ''
    monkeypatch.setattr(deploy, 'run', run)
    monkeypatch.setattr(deploy, 'kubectl_diff', lambda manifest: diffs.append(manifest) or differs)
    monkeypatch.setattr(deploy, 'query', lambda sql: queries.append(sql) or ('7' if 'returning drain_generation' in sql else 't'))
    monkeypatch.setattr(deploy, 'module_e2e', lambda commit=None: events.append((('e2e',), None)))
    return events, queries, diffs


def test_a_later_release_applies_the_committed_manifest_with_the_candidate_image_after_the_drain(monkeypatch):
    events, queries, diffs = existing_deployment_cluster(monkeypatch)
    deploy.replace('packet-analysis', IMAGE, 'synthetic-snapshot', 20)
    applied = [(i, payload) for i, (args, payload) in enumerate(events) if 'apply' in args]
    assert len(applied) == 1, 'only the manifest set; the volume claim is first-release only'
    index, manifest = applied[0]
    assert manifest == deploy.render_packet_analysis(IMAGE)
    assert manifest.count('image: ') == 1 and IMAGE in manifest and 'nexus-ui2-service@' not in manifest
    assert 'memory: 24Gi' in manifest and '-Xmx6g' in manifest, 'env and resources ship with the code'
    assert diffs == [manifest], 'the candidate manifest is checked against the cluster before the drain'
    # The apply restarts the pod, so it happens only after the drain barrier, never before.
    drain = next(i for i, sql in enumerate(queries) if 'drain_requested=true' in sql.replace(' ', ''))
    assert drain >= 0 and not any('set' in args and 'image' in args for args, _ in events), 'no separate set image'
    rollout = next(i for i, (args, _) in enumerate(events) if 'rollout' in args)
    assert index < rollout


def test_the_manifest_is_validated_before_any_drain(monkeypatch):
    events, queries, diffs = existing_deployment_cluster(monkeypatch)
    monkeypatch.setattr(deploy, 'kubectl_diff', lambda manifest: (_ for _ in ()).throw(deploy.Blocked('diff failed')))
    with pytest.raises(deploy.Blocked, match='diff failed'):
        deploy.replace('packet-analysis', IMAGE, 'synthetic-snapshot', 20)
    assert not queries and not any('apply' in args for args, _ in events), 'nothing was drained or applied'


def test_a_manifest_with_other_than_one_image_line_is_refused(monkeypatch, tmp_path):
    for text in ('kind: Deployment\n', '  image: a\n  image: b\n'):
        (tmp_path / 'deploy/ui2').mkdir(parents=True, exist_ok=True)
        (tmp_path / deploy.PACKET_ANALYSIS_MANIFEST).write_text(text)
        monkeypatch.setattr(deploy, 'REPO', tmp_path)
        events, queries, diffs = existing_deployment_cluster(monkeypatch)
        with pytest.raises(deploy.Blocked, match='exactly one workload image'):
            deploy.replace('packet-analysis', IMAGE, 'synthetic-snapshot', 20)
        assert not queries and not any('apply' in args for args, _ in events)


def test_a_rollback_restores_only_the_recorded_image(monkeypatch):
    events, queries, diffs = existing_deployment_cluster(monkeypatch)
    deploy.replace('packet-analysis', PREVIOUS, 'synthetic-snapshot', 20, rollback=True)
    assert any(args[-1] == 'packet-analysis=' + PREVIOUS for args, _ in events if 'set' in args)
    assert not any('apply' in args for args, _ in events) and not diffs, 'the forward manifest is not re-applied'


def test_kubectl_diff_reads_the_exit_code_as_difference(monkeypatch):
    class Result:
        def __init__(self, code):
            self.returncode, self.stdout, self.stderr = code, 'diff text', 'error text'
    seen = []
    for code, expected in ((0, False), (1, True)):
        monkeypatch.setattr(deploy.subprocess, 'run', lambda *a, _c=code, **kw: seen.append((a, kw)) or Result(_c))
        assert deploy.kubectl_diff('manifest') is expected
    assert seen[0][0][0] == ('kubectl', '-n', 'ui2', 'diff', '--server-side', '--force-conflicts', '-f', '-')
    assert seen[0][1]['input'] == 'manifest'
    monkeypatch.setattr(deploy.subprocess, 'run', lambda *a, **kw: Result(2))
    with pytest.raises(deploy.Blocked, match='exit 2'):
        deploy.kubectl_diff('manifest')


MAIN = 'registry.example.invalid/main@sha256:' + 'c' * 64


def run_main(monkeypatch, tmp_path, argv, capsys):
    """module_deploy.main against a synthetic snapshot; records which image each target is replaced with."""
    replaced = []
    monkeypatch.setattr(deploy, 'replace', lambda target, image, *a, **kw: replaced.append((target, image, kw.get('rollback', False))))
    monkeypatch.setattr(deploy, 'prepare_policy_public_trust', lambda: None)
    images = [{'kind': 'Deployment', 'workload': 'ui2-service', 'container': 'service', 'image': OLD},
              {'kind': 'Deployment', 'workload': 'ui2-packet-analysis', 'container': 'packet-analysis', 'image': IMAGE}]
    monkeypatch.setattr(snapshot, 'load_snapshot', lambda directory: {'runtime': {'compatible_runtime': True}, 'images': {'ui2': images}})
    monkeypatch.setattr(sys, 'argv', ['module_deploy.py', '--snapshot', str(tmp_path / 'snap')] + argv)
    code = 0
    try:
        deploy.main()
    except SystemExit as exit_:
        code = exit_.code
    return replaced, code, capsys.readouterr().out


def test_the_packet_analysis_target_gets_the_engine_image_never_the_main_one(monkeypatch, tmp_path, capsys):
    replaced, code, _ = run_main(monkeypatch, tmp_path, ['--targets', 'service packet-analysis', '--image', MAIN,
                                                         '--packet-analysis-image', IMAGE], capsys)
    assert code == 0
    assert replaced == [('service', MAIN, False), ('packet-analysis', IMAGE, False)]


def test_a_missing_engine_image_fails_closed_before_any_replacement(monkeypatch, tmp_path, capsys):
    replaced, code, out = run_main(monkeypatch, tmp_path, ['--targets', 'service packet-analysis', '--image', MAIN], capsys)
    assert code == 5 and not replaced
    assert 'requires --packet-analysis-image' in out


@pytest.mark.parametrize('engine,message', [('registry.example.invalid/pa:latest', 'must be immutable'), (MAIN, 'must differ')])
def test_a_bad_engine_image_is_refused(monkeypatch, tmp_path, capsys, engine, message):
    replaced, code, out = run_main(monkeypatch, tmp_path, ['--targets', 'packet-analysis', '--image', MAIN,
                                                           '--packet-analysis-image', engine], capsys)
    assert code == 5 and not replaced and message in out


def test_targets_without_the_engine_do_not_need_an_engine_image(monkeypatch, tmp_path, capsys):
    replaced, code, _ = run_main(monkeypatch, tmp_path, ['--targets', 'service', '--image', MAIN], capsys)
    assert code == 0 and replaced == [('service', MAIN, False)]


def test_a_rollback_uses_the_snapshot_engine_image_and_needs_no_argument(monkeypatch, tmp_path, capsys):
    replaced, code, _ = run_main(monkeypatch, tmp_path, ['--targets', 'service packet-analysis', '--rollback'], capsys)
    assert code == 0 and replaced == [('service', OLD, True), ('packet-analysis', IMAGE, True)]


def test_the_build_script_rolls_the_engine_image_and_never_the_main_one_to_packet_analysis():
    source = (ROOT / 'deploy/ui2-image-build/run_build.sh').read_text()
    assert '${PA_IMAGE:+--packet-analysis-image "$PA_IMAGE"}' in source
    pruning = source[source.index('if [ -z "$PA_IMAGE" ]'):source.index('echo "Updating selected deployments..."')]
    assert 'packet-analysis removed from the rollout targets' in pruning
    assert source.index('if [ -z "$PA_IMAGE" ]') > source.index('hosta_side_images.py" build')
    assert source.index('if [ -z "$PA_IMAGE" ]') > source.index('PA_IMAGE="$(printf')


@pytest.mark.skipif(shutil.which('bash') is None, reason='needs bash')
@pytest.mark.parametrize('targets,expected', [
    ('service worker packet-analysis', 'service worker'), ('packet-analysis', ''),
    ('service,packet-analysis,policy', 'service policy'), ('service', 'service')])
def test_without_an_engine_image_the_target_list_drops_packet_analysis(targets, expected):
    source = (ROOT / 'deploy/ui2-image-build/run_build.sh').read_text()
    block = source[source.index('if [ -z "$PA_IMAGE" ]'):source.index('echo "Updating selected deployments..."')]
    result = subprocess.run(['bash', '-c', 'set -euo pipefail\nPA_IMAGE=""\nNEXUS_DEPLOY_TARGETS="$1"\n' + block +
                            'printf "[%s]" "$NEXUS_DEPLOY_TARGETS"', 'x', targets], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert result.stdout.endswith('[' + expected + ']')
    assert ('NOTE: packet-analysis removed' in result.stdout) == ('packet-analysis' in targets)


def test_full_rollback_keeps_packet_analysis_self_owned(monkeypatch):
    calls = []
    monkeypatch.setattr(snapshot, 'sql', lambda text: calls.append(text) or 't')
    monkeypatch.setattr(snapshot, 'get', lambda *a: {'items': []})
    monkeypatch.setattr(snapshot, 'run', lambda *a, **kw: None)
    snapshot.stop_split_runtime('synthetic-snapshot')
    ownership = next(sql for sql in calls if 'full_rollback_ownership' in sql)
    # Script Execution slice 2 adds script_runner as the second self-owned module (KEEP_ON_ROLLBACK).
    assert "effective_owner=case when module in ('change','packet_analysis','script_runner') then module else 'general' end" in ownership
    assert "fallback_enabled=case when module='general' or module in ('change','packet_analysis','script_runner') then fallback_enabled else true end" in ownership


def test_full_rollback_keeps_and_restarts_an_added_packet_analysis_workload(tmp_path, monkeypatch, capfd):
    sys.path.insert(0, str(ROOT / 'tools/tests'))
    import test_release_snapshot as helpers
    monkeypatch.setattr(helpers, 'rs', snapshot)
    directory, _ = helpers.capture(tmp_path, monkeypatch)
    added = helpers.workload(name='ui2-packet-analysis')
    calls = helpers.mock_cluster(monkeypatch, version='154', items=[helpers.workload(), added])
    monkeypatch.setattr(snapshot, 'runtime_state', lambda: {'compatible_runtime': True, 'modules': [], 'tasks': []})
    monkeypatch.setattr(snapshot, 'stop_split_runtime', lambda name: calls.append((('stop_split', name), None)))
    helpers.diff_mock(monkeypatch)
    snapshot.rollback(tmp_path, str(directory), True, True)
    output = capfd.readouterr().out
    assert 'Keep self-owned workload: ui2/Deployment/ui2-packet-analysis' in output
    assert not any('delete' in args and 'ui2-packet-analysis' in args for args, _ in calls)
    stopped = next(i for i, (args, _) in enumerate(calls) if 'stop_split' in args)
    restarted = next(i for i, (args, _) in enumerate(calls) if 'deployment/ui2-packet-analysis' in args and '--replicas=1' in args)
    assert stopped < restarted


@pytest.mark.parametrize('present', [True, False])
def test_split_rollback_restores_the_recorded_digest_or_leaves_the_module_running(monkeypatch, capsys, present):
    images = [{'kind': 'Deployment', 'workload': 'ui2-worker', 'container': 'worker', 'image': IMAGE}]
    if present:
        images.append({'kind': 'Deployment', 'workload': 'ui2-packet-analysis', 'container': 'packet-analysis', 'image': OLD})
    manifest = {'runtime': {'compatible_runtime': True, 'modules': [
                    {'module': 'packet_analysis', 'effective_owner': 'packet_analysis'}]}, 'images': {'ui2': images}}
    events = []
    monkeypatch.setattr(deploy, 'replace', lambda *a, **kw: events.append((a[0], a[1])))
    monkeypatch.setattr(deploy, 'return_policy_to_general', lambda *a: events.append(('fallback',)))
    snapshot.split_rollback(manifest, 'synthetic-snapshot', True)
    output = capsys.readouterr().out
    assert ('fallback',) not in events
    if present:
        assert ('packet-analysis', OLD) in events
        assert 'self-owned; never general' in output
    else:
        assert all(event[0] != 'packet-analysis' for event in events)
        assert 'left running with its own ownership (never general)' in output


def test_a_snapshot_records_the_packet_analysis_digest_and_module_row(monkeypatch):
    items = [{'kind': 'Deployment', 'metadata': {'name': 'ui2-packet-analysis'},
              'spec': {'template': {'spec': {'containers': [{'name': 'packet-analysis', 'image': IMAGE}]}}}}]
    assert snapshot.pin_images(items, []) == [
        {'kind': 'Deployment', 'workload': 'ui2-packet-analysis', 'container': 'packet-analysis', 'image': IMAGE}]
    assert deploy.rollback_image({'runtime': {'compatible_runtime': True},
                                  'images': {'ui2': snapshot.pin_images(items, [])}}, 'packet-analysis') == IMAGE
    rows = json.dumps([{'module': 'packet_analysis', 'effective_owner': 'packet_analysis', 'fallback_enabled': False}])
    monkeypatch.setattr(snapshot, 'sql', lambda text: 't' if 'to_regclass' in text else rows if 'module_runtime_control' in text else '[]')
    assert snapshot.runtime_state()['modules'][0]['effective_owner'] == 'packet_analysis'


def yaml_load(repo, path):
    documents = [d for d in yaml.safe_load_all((repo / path).read_text()) if d]
    return documents[0] if len(documents) == 1 else {'kind': 'List', 'items': documents}


def test_preview_keeps_the_module_self_owned_and_exercises_its_claim(monkeypatch):
    reset = []
    monkeypatch.setattr(preview, 'k', lambda *a, **kw: reset.append(kw.get('input')) or '')
    preview.reset_preview_runtime()
    assert "effective_owner=CASE WHEN module IN ('packet_analysis','script_runner','change') THEN module ELSE 'general' END" in reset[0]
    assert "fallback_enabled=(module NOT IN ('packet_analysis','script_runner','change'))" in reset[0]
    assert "WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'" in preview.job_module_mapping(ROOT)
    statements = []
    monkeypatch.setattr(preview, 'load', lambda repo, path: yaml_load(repo, path))
    monkeypatch.setattr(preview, 'k', lambda *a, **kw: statements.append(kw.get('input') or '') or
                        ('CLAIM_PASS' if 'DO $$' in (kw.get('input') or '') else 't'))
    workers = preview.worker_templates(ROOT)
    preview.assert_module_claims(ROOT, workers)
    assert "module IN ('backup','change','general','packet_analysis','policy')" in statements[0]
    claim = next(sql for sql in statements if "capability TEXT := 'packet_analysis_run'" in sql)
    assert "'packet_analysis_case'" in claim
    statements.clear()
    preview.assert_module_claims(ROOT, [w for w in workers if w['component'] != 'packet-analysis'])
    assert not any("capability TEXT := 'packet_analysis_run'" in sql for sql in statements)
    assert "module IN ('backup','change','general','policy')" in statements[0]


def test_default_ship_targets_include_the_analysis_worker_last():
    for path, pattern in (("tools/delivery/hosta_deploy.sh", r'^TARGETS="([^"]+)"$'),
                          ("deploy/ui2-image-build/run_build.sh", r'NEXUS_DEPLOY_TARGETS:-([^}]+)\}')):
        targets = re.search(pattern, (ROOT / path).read_text(), re.M)[1].split()
        assert deploy.validate_targets(" ".join(targets)) == targets
        assert targets[-1] == 'packet-analysis', path


# ---------------------------------------------------------------------------------------------------------------------
# PO 2026-12-15 (Mythos M-02): its own database login, and the database ingress policy applied by the deploy
# ---------------------------------------------------------------------------------------------------------------------


def awaiting_secret_cluster(monkeypatch, deployment=True):
    """A cluster without Secret ui2-db-packet-analysis; records every kubectl call and drain query."""
    events, queries = [], []
    def run(*args, input=None, timeout=660):
        events.append((args, input))
        if 'secret' in args:
            return ''
        if args[:5] == ('kubectl', '-n', 'ui2', 'get', 'deployment') and 'ui2-packet-analysis' in args:
            if not deployment:
                return ''
            return OLD if 'jsonpath={.spec.template.spec.containers[0].image}' in args else json.dumps(
                {'spec': {'template': {'spec': {'containers': [{'image': OLD}]}}}})
        return ''
    monkeypatch.setattr(deploy, 'run', run)
    monkeypatch.setattr(deploy, 'kubectl_diff', lambda manifest: events.append((('diff',), manifest)) or True)
    monkeypatch.setattr(deploy, 'query', lambda sql: queries.append(sql) or 't')
    monkeypatch.setattr(deploy, 'module_e2e', lambda commit=None: events.append((('e2e',), None)))
    return events, queries


@pytest.mark.parametrize('deployment', [True, False])
def test_without_its_login_secret_the_release_leaves_the_analysis_pod_alone(monkeypatch, capsys, deployment):
    events, queries = awaiting_secret_cluster(monkeypatch, deployment)
    result = deploy.replace('packet-analysis', IMAGE, 'synthetic-snapshot', 20)
    assert result['unchanged'] is True and result['module'] == 'packet-analysis'
    assert result['old_digest'] == (OLD.rsplit('@', 1)[1] if deployment else None)
    assert not queries, 'no drain, no ownership change'
    calls = [args for args, _ in events]
    assert not any('apply' in args or 'set' in args or 'rollout' in args for args in calls)
    assert not any(args == ('diff',) for args in calls) and ('e2e',) not in calls
    out = capsys.readouterr().out
    assert 'Secret ui2-db-packet-analysis not present yet' in out and 'README-packet-analysis-db-login.md' in out


def test_a_rollback_never_waits_for_the_login_secret(monkeypatch):
    events, queries, diffs = existing_deployment_cluster(monkeypatch)
    seen = []
    base = deploy.run
    monkeypatch.setattr(deploy, 'run', lambda *a, **kw: seen.append(a) or ('' if 'secret' in a else base(*a, **kw)))
    deploy.replace('packet-analysis', PREVIOUS, 'synthetic-snapshot', 20, rollback=True)
    assert not any('secret' in args for args in seen), 'the recorded image is restored whatever the Secret'
    assert any(args[-1] == 'packet-analysis=' + PREVIOUS for args, _ in events if 'set' in args)


def test_the_committed_manifest_names_the_secret_the_release_waits_for():
    manifest = deploy.render_packet_analysis(IMAGE)
    assert 'secretName: ' + deploy.PACKET_ANALYSIS_DB_SECRET + '\n' in manifest
    assert 'secretName: ui2-db\n' not in manifest


DATABASE_POLICY = (ROOT / deploy.DATABASE_POLICY_MANIFEST).read_text()


def pod(name, component, url=True, phase='Running', part_of='nexus-ui2'):
    env = [{'name': 'UI2_DB_URL', 'value': 'jdbc:postgresql://$(UI2_DB_HOST):5432/ui2'}] if url else []
    return {'metadata': {'name': name, 'labels': {'app.kubernetes.io/part-of': part_of, 'app.kubernetes.io/component': component}},
            'status': {'phase': phase}, 'spec': {'containers': [{'env': env}]}}


def test_the_policy_lists_every_database_client_the_manifests_declare():
    admitted = deploy.database_policy_components(DATABASE_POLICY)
    assert admitted == {'service', 'worker', 'backup', 'policy', 'packet-analysis', 'script-runner', 'change', 'migration'}
    live = [pod('a', c) for c in sorted(admitted)] + [pod('db', 'database', url=False), pod('cfg', 'configuration', url=False),
            pod('job', 'e2e', url=False), pod('done', 'unknown', phase='Succeeded')]
    assert deploy.database_clients_not_admitted(DATABASE_POLICY, json.dumps({'items': live})) == []


def init_container_client():
    """A pod whose only PostgreSQL URL is in an init container (a Flyway-style bootstrap)."""
    stranger = pod('init-only', 'inventory', url=False)
    stranger['spec'] = {'containers': [{'env': []}], 'initContainers': [{'env': [
        {'name': 'FLYWAY_URL', 'value': 'jdbc:postgresql://192.0.2.10:5432/ui2'}]}]}
    return stranger


@pytest.mark.parametrize('stranger', [pod('new-client', 'inventory'), pod('look-alike', 'service', part_of='other'),
                                      init_container_client()])
def test_a_database_client_missing_from_the_policy_stops_the_release_before_it_is_applied(monkeypatch, stranger):
    calls = []
    def run(*args, input=None, timeout=660):
        calls.append(args)
        return json.dumps({'items': [pod('ok', 'service'), stranger]}) if 'pods' in args else 'statefulset.apps/ui2-db'
    monkeypatch.setattr(deploy, 'run', run)
    with pytest.raises(deploy.Blocked, match='not on its allow list: ' + stranger['metadata']['name']):
        deploy.ensure_database_policy()
    assert not any('apply' in args for args in calls)


def test_the_policy_is_applied_once_per_release_and_never_for_an_external_database(monkeypatch, capsys):
    calls = []
    def run(*args, input=None, timeout=660):
        calls.append((args, input))
        if 'statefulset' in args:
            return 'statefulset.apps/ui2-db'
        return json.dumps({'items': [pod(c, c) for c in ('service', 'worker', 'packet-analysis')]}) if 'pods' in args else ''
    monkeypatch.setattr(deploy, 'run', run)
    deploy.ensure_database_policy()
    (applied,) = [payload for args, payload in calls if 'apply' in args]
    assert applied == DATABASE_POLICY and 'name: ui2-db-ingress' in applied
    assert 'database ingress policy: applied' in capsys.readouterr().out
    calls.clear()
    monkeypatch.setattr(deploy, 'run', lambda *args, input=None, timeout=660: calls.append(args) or '')
    deploy.ensure_database_policy()
    assert not any('apply' in args for args in calls) and 'not applied' in capsys.readouterr().out


@pytest.mark.parametrize('flag,rollback,applied', [(True, False, True), (False, False, False), (True, True, False)])
def test_main_applies_the_policy_only_when_asked_and_never_for_a_rollback(monkeypatch, tmp_path, capsys, flag, rollback, applied):
    seen = []
    monkeypatch.setattr(deploy, 'ensure_database_policy', lambda: seen.append('policy'))
    argv = ['--targets', 'service', '--image', MAIN] + (['--database-policy'] if flag else []) + (['--rollback'] if rollback else [])
    replaced, code, _ = run_main(monkeypatch, tmp_path, argv, capsys)
    assert code == 0 and replaced
    assert (seen == ['policy']) is applied


def test_the_build_script_asks_for_the_policy_on_every_rollout():
    source = (ROOT / 'deploy/ui2-image-build/run_build.sh').read_text()
    line = next(l for l in source.splitlines() if 'module_deploy.py" --targets' in l)
    assert '--database-policy' in line
