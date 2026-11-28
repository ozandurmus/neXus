#!/usr/bin/env node
// Policy Insights real-data measurement harness: COUNTS ONLY.
// Live:       run through ~/Codo/ops-scripts/runprobe.sh (machine token arrives in env T, in-cluster URLs).
// Self-test:  node measure.mjs --self-test [--stub stub.json]   (no network, no token; see README.md)
// Single file on purpose: runprobe copies exactly one .mjs into the cluster.
//
// Output contract: numbers, booleans and a few closed-vocabulary words only. Policy ids, names, addresses and rule
// text are never printed; policy ids stay inside this script. As a last guard every output line is checked against the
// ids seen during the run before it is written.
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { realpathSync, readFileSync } from 'node:fs';

const MAX_TRIES = 12;
const RETRY_PAUSE_MS = 20_000;
const INSIGHT_TYPES = ['I1', 'I2', 'I3', 'I4', 'I5', 'I7', 'I8', 'I9', 'I10', 'I11', 'I12'];
const HEADLINE_TYPES = ['I1', 'I3', 'I4', 'I5', 'I9', 'I10'];
const GRADES = ['PROVEN', 'SUPPORTED', 'INDICATED', 'NOT_ESTABLISHED', 'NOT_EVALUABLE'];
const WORD = /^[A-Z][A-Z0-9_]{0,47}$/; // closed vocabulary words (verdicts, refusal keys); anything else is dropped
const CP_PACKAGES = 2;
const PAN_PACKAGES = 1;

const num = v => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const bool = v => (typeof v === 'boolean' ? v : null);
const word = v => (typeof v === 'string' && WORD.test(v) ? v : null);
const obj = v => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
const arr = v => (Array.isArray(v) ? v : []);
const sum = values => values.reduce((a, b) => a + (num(b) ?? 0), 0);
const pick = (o, keys) => Object.fromEntries(keys.map(k => [k, num(obj(o)[k])]));

/** Fetches one route with re-login and up to MAX_TRIES attempts; never exposes bodies or URLs in errors. */
export function makeClient({ fetchImpl, loginUrl, baseUrl, token, pause, log }) {
  let cookie = null;
  async function login() {
    const response = await fetchImpl(loginUrl, { method: 'POST', headers: { 'X-Nexus-Machine-Token': token },
      redirect: 'error', signal: AbortSignal.timeout(60_000) });
    if (response.status !== 200 && response.status !== 201) throw new Error(`login HTTP ${response.status}`);
    const value = /^ui2_session=[^;]+/.exec(response.headers.get('set-cookie') ?? '')?.[0];
    await response.json();
    if (!value) throw new Error('login without session cookie');
    cookie = value;
  }
  /** @returns {{ok: boolean, status: number, ms: number, tries: number, json: any}} */
  async function get(path, timeoutMs = 300_000) {
    let status = 0, tries = 0;
    for (; tries < MAX_TRIES;) {
      tries++;
      const started = performance.now();
      try {
        if (!cookie) await login();
        const response = await fetchImpl(new URL(path, baseUrl), { headers: { Cookie: cookie }, redirect: 'error',
          signal: AbortSignal.timeout(timeoutMs) });
        status = response.status;
        if (status === 200) {
          const json = await response.json();
          return { ok: true, status, ms: Math.round(performance.now() - started), tries, json };
        }
        await response.body?.cancel?.().catch(() => {});
      } catch (error) {
        status = 0; // network, abort, login or parse failure: reason text could carry a URL, so keep only the fact
      }
      cookie = null; // a ship rollout restarts the service: the session is gone, log in again
      if (tries < MAX_TRIES) {
        log(`retry route-attempt=${tries} last-status=${status}`);
        await pause(RETRY_PAUSE_MS);
      }
    }
    return { ok: false, status, ms: 0, tries, json: null };
  }
  return { get };
}

function rank(policies, vendor, count) {
  return policies.filter(p => p.vendor === vendor)
    .sort((a, b) => (b.rules ?? -1) - (a.rules ?? -1))
    .slice(0, count);
}

function hygieneView(result) {
  if (!result.ok) return { status: result.status, tries: result.tries };
  const body = obj(result.json);
  const coverage = obj(body.coverage);
  return {
    status: 200, tries: result.tries, ms: result.ms,
    rules: num(coverage.rules), shadowDecided: num(coverage.shadowProven), shadowUndecidable: num(coverage.shadowUnknown),
    hitsCollected: num(coverage.hitsCollected), hitsMissing: num(coverage.hitsMissing),
    budgetReached: bool(body.budgetReached),
    classCounts: Object.fromEntries(Object.entries(obj(body.counts)).filter(([k, v]) => /^[a-zA-Z_]{1,32}$/.test(k) && num(v) !== null)),
  };
}

function insightsView(result) {
  if (!result.ok) return { status: result.status, tries: result.tries };
  const body = obj(result.json);
  if (body.supported !== true) return { status: 200, tries: result.tries, ms: result.ms, supported: false };
  const counts = obj(body.counts), byType = obj(body.byType), byGrade = obj(body.byGrade);
  const union = obj(body.unionCover), partial = obj(body.partialShadow), merge = obj(body.merge), reorder = obj(body.safeReorder);
  const notEvaluableCount = o => sum(arr(o.notEvaluable).map(row => obj(row).rules ?? obj(row).count));
  const notProven = { I3: num(union.notProven), I4: num(partial.notProven), I5: num(merge.notProven), I7: num(reorder.notProven) };
  return {
    status: 200, tries: result.tries, ms: result.ms, supported: true, complete: bool(body.complete),
    rules: num(counts.rules), decided: num(counts.decided),
    undecidable: num(counts.rules) !== null && num(counts.decided) !== null ? counts.rules - counts.decided : null,
    notReadable: num(counts.notReadable), waiting: num(counts.waiting),
    upToWithLogs: num(counts.upToWithLogs), disabledRules: num(counts.disabledRules),
    insightsTotal: num(body.total),
    byType: Object.fromEntries(INSIGHT_TYPES.map(t => [t, num(byType[t])])),
    headline: Object.fromEntries(HEADLINE_TYPES.map(t => [t, num(byType[t])])),
    byGrade: Object.fromEntries(GRADES.map(g => [g, num(byGrade[g])])),
    i3: { ...pick(union, ['evaluated', 'covered', 'notProven']), notEvaluable: notEvaluableCount(union) },
    i4: { ...pick(partial, ['evaluated', 'partial', 'differentAction', 'notProven']), notEvaluable: notEvaluableCount(partial) },
    i5Merge: { ...pick(merge, ['evaluated', 'candidates', 'alreadyShadowed', 'differsInSeveralCells', 'differentEffect',
      'differentInstallOn', 'anchorBlocked', 'notProven']), notEvaluable: notEvaluableCount(merge) },
    i7Reorder: { ...pick(reorder, ['evaluated', 'safe', 'safeInspectionChanges', 'unsafeDifferentEffect', 'anchorBlocked',
      'crossesSection', 'notProven']), notEvaluable: notEvaluableCount(reorder) },
    budgetReached: Object.values(notProven).some(v => (v ?? 0) > 0),
    notProven,
  };
}

function proposalView(result) {
  if (!result.ok) return { status: result.status, tries: result.tries };
  const body = obj(result.json);
  if (body.supported !== true) return { status: 200, tries: result.tries, ms: result.ms, supported: false };
  const steps = arr(body.steps).map(obj);
  const refused = Object.fromEntries(Object.entries(obj(body.refused)).filter(([k, v]) => WORD.test(k) && num(v) !== null));
  return {
    status: 200, tries: result.tries, ms: result.ms, supported: true,
    accepted: num(body.accepted), stepsTotal: steps.length, stepsRejectedByOwnProof: steps.filter(s => s.accepted === false).length,
    refusedTotal: sum(Object.values(refused)), refused,
    candidatesTotal: num(body.candidatesTotal), tried: num(body.tried), notTried: num(body.notTried),
    truncated: bool(body.truncated), budgetStopped: bool(body.budgetStopped), inspectionChanges: bool(body.inspectionChanges),
    packageVerdict: word(body.packageVerdict), emptyReason: word(body.emptyReason),
    sectionsMoved: arr(body.order).length,
  };
}

function fleetView(result) {
  if (!result.ok) return { status: result.status, tries: result.tries };
  const body = obj(result.json);
  return { status: 200, tries: result.tries, ms: result.ms, rules: num(body.rules), pending: num(body.pending),
    containers: arr(body.containers).length, totals: Object.fromEntries(Object.entries(obj(body.totals))
      .filter(([k, v]) => /^[a-zA-Z]{1,24}$/.test(k) && num(v) !== null)) };
}

/**
 * Runs the whole measurement. `emit` receives one JSON line per record. Returns the records so the self-test can assert.
 */
export async function measure({ client, emit }) {
  const secrets = new Set(); // every id seen, used only to refuse leaking output
  const write = record => {
    const line = JSON.stringify(record);
    for (const secret of secrets) if (secret && line.includes(secret)) throw new Error('refusing to print: output contains an id');
    emit(line + '\n');
    return record;
  };
  const out = [];

  const matrix = await client.get('/api/v2/zone-matrix/summary?limit=1');
  const catalog = await client.get('/api/v2/policy/devices');
  if (!catalog.ok) {
    out.push(write({ record: 'abort', reason: 'policy catalog unavailable', status: catalog.status, tries: catalog.tries }));
    return out;
  }
  const rulesById = new Map();
  for (const entry of arr(obj(catalog.json).policies)) {
    const e = obj(entry);
    if (typeof e.id === 'string') { secrets.add(e.id); rulesById.set(e.id, { vendor: e.vendor, rules: num(e.ruleCount) }); }
  }
  const matrixIds = new Set();
  if (matrix.ok) for (const p of arr(obj(matrix.json).policies)) {
    const id = obj(p).policy_id;
    if (typeof id === 'string') { secrets.add(id); matrixIds.add(id); }
  }
  // Policy ids come from the zone-matrix summary; the catalog gives the vendor and the rule count. Without a usable
  // zone-matrix list (route failed or empty) the catalog alone is the universe.
  const universe = (matrixIds.size ? [...matrixIds] : [...rulesById.keys()]).map(id => ({
    id, vendor: rulesById.get(id)?.vendor ?? obj(arr(obj(matrix.json).policies).find(p => obj(p).policy_id === id)).vendor,
    rules: rulesById.get(id)?.rules ?? null,
  }));
  const chosen = [
    ...rank(universe, 'CP', CP_PACKAGES).map((p, i) => ({ ...p, label: `CP-${i + 1}` })),
    ...rank(universe, 'PAN', PAN_PACKAGES).map((p, i) => ({ ...p, label: `PAN-${i + 1}` })),
  ];

  out.push(write({ record: 'run', zoneMatrixListed: matrixIds.size, zoneMatrixStatus: matrix.status,
    catalogPolicies: rulesById.size, packages: chosen.length, retryLimit: MAX_TRIES, retryPauseSeconds: RETRY_PAUSE_MS / 1000 }));
  out.push(write({ record: 'fleetHygiene', ...fleetView(await client.get('/api/v2/policy/hygiene-summary')) }));

  const totals = { ms: 0 };
  for (const p of chosen) {
    const id = encodeURIComponent(p.id);
    // Order matters for the timings: hygiene computes the shadow analysis first, insights then adds the I3/I4/I5/I7
    // passes on top of that cached analysis, and the proposal runs its own bounded search. Each ms value is the
    // response time of the successful attempt (retry waits excluded); a call answered from the service's per-snapshot
    // cache is warm, so run once right after a rollout for cold numbers.
    const hygiene = hygieneView(await client.get(`/api/v2/policy/policies/${id}/hygiene?page=0&days=90`));
    const insights = insightsView(await client.get(`/api/v2/policy/policies/${id}/insights?page=0&days=90`));
    const proposal = proposalView(await client.get(`/api/v2/policy/policies/${id}/proposal?days=90`));
    const engineMs = [hygiene, insights, proposal].reduce((a, v) => a + (num(v.ms) ?? 0), 0);
    totals.ms += engineMs;
    out.push(write({ record: 'package', package: p.label, vendor: p.vendor, rulesInCatalog: p.rules, engineMs,
      hygiene, insights, proposal }));
  }
  out.push(write({ record: 'done', packages: chosen.length, engineMsTotal: totals.ms }));
  return out;
}

export async function runLive(env = process.env) {
  const token = env.NEXUS_PROBE_MACHINE_TOKEN || env.T || env.NEXUS_E2E_MACHINE_TOKEN;
  if (!token) throw new Error('machine token is missing');
  const client = makeClient({
    fetchImpl: fetch, token, pause: sleep,
    baseUrl: env.POLICY_MEASURE_BASE_URL || 'http://ui2-service.ui2.svc.cluster.local:8080/',
    loginUrl: env.POLICY_MEASURE_LOGIN_URL || 'http://ui2-service-internal.ui2.svc.cluster.local:8086/internal/machine-session',
    log: line => process.stderr.write(line + '\n'),
  });
  await measure({ client, emit: text => process.stdout.write(text) });
}

// ---------------------------------------------------------------------------------------------------------------------
// Self-test: a stub service (no network) with sentinel ids/names that must never reach the output, and injected failures
// on login and on a route to prove the retry-with-re-login path.

const SENTINEL = { cpBig: 'aaaaaaaa-0000-4000-8000-00000000c001', cpMid: 'aaaaaaaa-0000-4000-8000-00000000c002',
  cpSmall: 'aaaaaaaa-0000-4000-8000-00000000c003', panBig: 'bbbbbbbb-0000-4000-8000-00000000a001',
  panSmall: 'bbbbbbbb-0000-4000-8000-00000000a002' };

export const BUILTIN_STUB = {
  failures: { loginFirst: 1, routeFirst: { path: 'insights', status: 503, times: 2 } },
  zoneMatrix: { policies: [
    { policy_id: SENTINEL.cpBig, policy_name: 'SENTINEL-NAME-1', vendor: 'CP' },
    { policy_id: SENTINEL.cpMid, policy_name: 'SENTINEL-NAME-2', vendor: 'CP' },
    { policy_id: SENTINEL.cpSmall, policy_name: 'SENTINEL-NAME-3', vendor: 'CP' },
    { policy_id: SENTINEL.panBig, policy_name: 'SENTINEL-NAME-4', vendor: 'PAN' },
    { policy_id: SENTINEL.panSmall, policy_name: 'SENTINEL-NAME-5', vendor: 'PAN' } ] },
  catalog: { policies: [
    { id: SENTINEL.cpSmall, name: 'SENTINEL-NAME-3', vendor: 'CP', ruleCount: 10 },
    { id: SENTINEL.cpBig, name: 'SENTINEL-NAME-1', vendor: 'CP', ruleCount: 4000 },
    { id: SENTINEL.cpMid, name: 'SENTINEL-NAME-2', vendor: 'CP', ruleCount: 900 },
    { id: SENTINEL.panSmall, name: 'SENTINEL-NAME-5', vendor: 'PAN', ruleCount: 50 },
    { id: SENTINEL.panBig, name: 'SENTINEL-NAME-4', vendor: 'PAN', ruleCount: 2500 } ] },
  fleet: { rules: 7460, pending: 0, containers: [{ sourceName: 'SENTINEL-NAME-9' }], totals: { unused: 12, shadowed: 3 } },
  hygiene: Object.fromEntries(Object.values(SENTINEL).map(id => [id, { budgetReached: id === SENTINEL.cpBig, counts: { shadowed: 5, unused: 7 },
    coverage: { rules: 100, shadowProven: 80, shadowUnknown: 20, hitsCollected: 90, hitsMissing: 10 } }])),
  insights: Object.fromEntries([SENTINEL.cpBig, SENTINEL.cpMid].map(id => [id, {
    supported: true, complete: true, total: 31,
    counts: { rules: 4000, decided: 3500, notReadable: 200, waiting: 300, upToWithLogs: 3900, disabledRules: 4 },
    byType: { I1: 5, I3: 4, I4: 3, I5: 2, I7: 6, I9: 7, I10: 8 },
    byGrade: { PROVEN: 11, SUPPORTED: 5, INDICATED: 1, NOT_ESTABLISHED: 2, NOT_EVALUABLE: 3 },
    unionCover: { evaluated: 90, covered: 4, notProven: id === SENTINEL.cpBig ? 6 : 0, notEvaluable: [{ reason: 'X', rules: 2 }] },
    partialShadow: { evaluated: 80, partial: 3, differentAction: 1, notProven: 0, notEvaluable: [] },
    merge: { evaluated: 70, candidates: 2, alreadyShadowed: 1, differsInSeveralCells: 30, differentEffect: 5, differentInstallOn: 0, anchorBlocked: 2, notProven: 0, notEvaluable: [] },
    safeReorder: { evaluated: 3, safe: 2, safeInspectionChanges: 1, unsafeDifferentEffect: 0, anchorBlocked: 0, crossesSection: 0, notProven: 0, notEvaluable: [] },
    insights: [{ insightId: 'SENTINEL-NAME-I', rules: [{ name: 'SENTINEL-RULE-TEXT' }] }] }])
    .concat([[SENTINEL.panBig, { vendor: 'PAN', supported: false }]])),
  proposal: Object.fromEntries([SENTINEL.cpBig, SENTINEL.cpMid].map(id => [id, {
    supported: true, packageVerdict: 'EQUIVALENT', label: 'no behaviour change', accepted: 2, inspectionChanges: false, budgetStopped: false,
    emptyReason: null, candidatesTotal: 40, tried: 25, notTried: 15, truncated: true,
    refused: { UNSAFE_DIFFERENT_EFFECT: 1, ANCHOR_BLOCKED: 0, NOT_PROVEN: 2 },
    steps: [{ accepted: true, subject: { ruleName: 'SENTINEL-RULE-TEXT' } }, { accepted: true }, { accepted: false }, { accepted: false }, { accepted: false }],
    order: [{ sectionId: 'SENTINEL-SECTION', before: ['x'], after: ['y'] }] }])
    .concat([[SENTINEL.panBig, { vendor: 'PAN', supported: false }]])),
};

export function stubFetch(stub) {
  const state = { logins: 0, loginFailures: 0, routeFailures: 0, calls: [] };
  const route = (path, id) => {
    if (path.startsWith('/api/v2/zone-matrix/summary')) return stub.zoneMatrix;
    if (path === '/api/v2/policy/devices') return stub.catalog;
    if (path === '/api/v2/policy/hygiene-summary') return stub.fleet;
    const m = /^\/api\/v2\/policy\/policies\/([^/]+)\/(hygiene|insights|proposal)$/.exec(path);
    return m ? (stub[m[2]] ?? {})[decodeURIComponent(m[1])] : undefined;
  };
  const json = (status, body, headers = {}) => ({ status, ok: status < 300, headers: { get: k => headers[k.toLowerCase()] ?? null },
    json: async () => body, body: { cancel: async () => {} } });
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (init.method === 'POST' && u.pathname === '/internal/machine-session') {
      if (state.logins === 0 && (stub.failures?.loginFirst ?? 0) > state.loginFailures) { state.loginFailures++; return json(503, {}); }
      state.logins++;
      return json(200, { csrf_token: 'x' }, { 'set-cookie': `ui2_session=stub${state.logins}; Path=/` });
    }
    if (!/^ui2_session=stub\d+$/.test(init.headers?.Cookie ?? '')) return json(401, {});
    const failure = stub.failures?.routeFirst;
    if (failure && u.pathname.endsWith(`/${failure.path}`) && state.routeFailures < failure.times) {
      state.routeFailures++;
      return json(failure.status, {});
    }
    const found = route(u.pathname + (u.search.startsWith('?limit') ? u.search : ''), '') ?? route(u.pathname, '');
    state.calls.push(u.pathname.replace(/[0-9a-f-]{36}/g, '<id>'));
    return found === undefined ? json(404, {}) : json(200, found);
  };
  return { fetchImpl, state };
}

export async function selfTest(stubPath) {
  const stub = stubPath ? JSON.parse(readFileSync(stubPath, 'utf8')) : BUILTIN_STUB;
  const { fetchImpl, state } = stubFetch(stub);
  const pauses = [];
  const client = makeClient({ fetchImpl, token: 't', baseUrl: 'http://stub.invalid/', loginUrl: 'http://stub.invalid/internal/machine-session',
    pause: async ms => { pauses.push(ms); }, log: () => {} });
  let text = '';
  const records = await measure({ client, emit: line => { text += line; } });
  const failures = [];
  const check = (cond, what) => { if (!cond) failures.push(what); };
  const pkg = label => records.find(r => r.record === 'package' && r.package === label);
  const forbidden = [...Object.values(SENTINEL), 'SENTINEL-'];
  check(!forbidden.some(f => text.includes(f)), 'output leaks an id, name or rule text');
  check(!/\b\d{1,3}(\.\d{1,3}){3}\b/.test(text), 'output contains an address');
  if (stubPath) {
    check(records.some(r => r.record === 'done'), 'run did not finish');
  } else {
    check(records.filter(r => r.record === 'package').map(r => r.package).join() === 'CP-1,CP-2,PAN-1', 'package selection/order');
    check(pkg('CP-1')?.rulesInCatalog === 4000 && pkg('CP-2')?.rulesInCatalog === 900 && pkg('PAN-1')?.rulesInCatalog === 2500, 'ranking by rule count');
    const i = pkg('CP-1')?.insights;
    check(i?.decided === 3500 && i?.undecidable === 500, 'decided/undecidable');
    check(JSON.stringify(i?.headline) === '{"I1":5,"I3":4,"I4":3,"I5":2,"I9":7,"I10":8}', 'I1/I3/I4/I5/I9/I10 counts');
    check(i?.i5Merge?.candidates === 2 && i?.i7Reorder?.safe === 2, 'merge/reorder counts');
    check(i?.budgetReached === true && pkg('CP-2')?.insights?.budgetReached === false, 'insights budget flag');
    check(pkg('CP-1')?.hygiene?.budgetReached === true, 'hygiene budget flag');
    const p = pkg('CP-1')?.proposal;
    check(p?.accepted === 2 && p?.stepsRejectedByOwnProof === 3 && p?.refusedTotal === 3 && p?.truncated === true, 'proposal counts');
    check(pkg('PAN-1')?.insights?.supported === false && pkg('PAN-1')?.hygiene?.shadowDecided === 80, 'PAN is hygiene-only');
    check(state.loginFailures === 1 && state.routeFailures === 2, 'injected failures were exercised');
    check(state.logins >= 3, 're-login after each failed attempt');
    check(pauses.length === 3 && pauses.every(ms => ms === RETRY_PAUSE_MS), 'retry pause is 20 s per failed attempt');
    check(text.trim().split('\n').every(line => { try { JSON.parse(line); return true; } catch { return false; } }), 'every line is JSON');
  }
  // Retry limit: a route that never answers 200 stops after exactly MAX_TRIES attempts.
  let attempts = 0, waits = 0;
  const dead = makeClient({ fetchImpl: async () => { attempts++; return { status: 503, ok: false, headers: { get: () => null }, json: async () => ({}), body: null }; },
    token: 't', baseUrl: 'http://stub.invalid/', loginUrl: 'http://stub.invalid/l', pause: async () => { waits++; }, log: () => {} });
  const r = await dead.get('/x');
  check(r.ok === false && r.tries === MAX_TRIES, 'retry limit');
  check(waits === MAX_TRIES - 1, 'no pause after the last attempt');
  return { ok: failures.length === 0, failures, output: text, loginsAttemptedForDead: attempts };
}

const isMain = process.argv[1] && realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1]);
if (isMain) {
  const args = process.argv.slice(2);
  if (args.includes('--self-test')) {
    const stubIndex = args.indexOf('--stub');
    selfTest(stubIndex >= 0 ? args[stubIndex + 1] : undefined).then(result => {
      process.stdout.write(result.output);
      process.stdout.write(result.ok ? 'SELF-TEST PASS\n' : `SELF-TEST FAIL: ${result.failures.join('; ')}\n`);
      process.exitCode = result.ok ? 0 : 1;
    }).catch(() => { process.stderr.write('SELF-TEST ERROR\n'); process.exitCode = 1; });
  } else {
    runLive().catch(error => {
      // Never print response bodies, URLs, tokens or HTTP-client exception text.
      process.stderr.write(`policy insights measurement failed (${error?.message === 'machine token is missing' ? error.message : 'see run records'})\n`);
      process.exitCode = 1;
    });
  }
}
