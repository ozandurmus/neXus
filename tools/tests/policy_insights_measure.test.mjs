import test from 'node:test';
import assert from 'node:assert/strict';
import { selfTest } from '../measurement/policy_insights_measure/measure.mjs';

test('policy insights measurement harness self-test passes against the built-in stub', async () => {
  const result = await selfTest();
  assert.deepEqual(result.failures, []);
  assert.equal(result.ok, true);
});
