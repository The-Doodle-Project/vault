import test from 'node:test';
import assert from 'node:assert/strict';
import { loadRules, toPayload, validate, main, channelFor } from './apply.mjs';

test('every rule file validates and scopes to service vault', () => {
  const rules = loadRules();
  assert.equal(rules.length, 4);
  for (const r of rules) {
    const p = toPayload(r, 'staging');
    const f = p.condition.compositeQuery.queries[0].spec.filter.expression;
    assert.match(f, /service\.name = 'vault' AND deployment\.environment = 'staging'/);
    assert.deepEqual(p.condition.thresholds.spec[0].channels, ['ntfy-vault']);
    assert.equal(p.labels.managed_by, 'vault/scripts/signoz/apply.mjs');
  }
});

test('production keeps the plain alert name, staging gets a suffix', () => {
  const [r] = loadRules();
  assert.equal(toPayload(r, 'production').alert, r.alert);
  assert.equal(toPayload(r, 'staging').alert, `${r.alert}-staging`);
});

test('a rule on another channel is rejected', () => {
  const [r] = loadRules();
  assert.throws(() => validate({ ...r, channels: ['ntfy-other'] }, `${r.alert}.json`), /channels/);
});

test('dry run sends nothing and --apply without keys fails', async () => {
  const out = [];
  assert.equal(await main([], {}, (m) => out.push(m)), 0);
  assert.equal(await main(['--apply'], {}, (m) => out.push(m)), 1);
});

test('production rules go to ntfy-vault-prod, staging to ntfy-vault', () => {
  assert.equal(channelFor('production'), 'ntfy-vault-prod');
  assert.equal(channelFor('staging'), 'ntfy-vault');
  for (const r of loadRules()) {
    assert.deepEqual(toPayload(r, 'production').condition.thresholds.spec[0].channels, ['ntfy-vault-prod']);
  }
});

test('latency rule compares plain nanoseconds: no target unit (a unit with no y-axis unit mis-scales, TDP-1048)', async () => {
  const { readFileSync } = await import('node:fs');
  const rule = JSON.parse(readFileSync(new URL('./rules/vault-latency-p95.json', import.meta.url), 'utf8'));
  const spec = toPayload(rule, 'staging').condition.thresholds.spec[0];
  assert.equal(spec.targetUnit, '');
  assert.equal(spec.target, 1000000000);
});

test('the no-requests rule also fires when SigNoz has no data at all', () => {
  const rule = loadRules().find((r) => r.alert === 'vault-no-requests');
  const c = toPayload(rule, 'production').condition;
  assert.equal(c.alertOnAbsent, true);
  assert.equal(c.absentFor, 2);
});

test('rules without absentForMinutes do not alert on absent data', () => {
  const rule = loadRules().find((r) => r.alert === 'vault-latency-p95');
  assert.equal(toPayload(rule, 'production').condition.alertOnAbsent, undefined);
});

test('the latency rule leaves out the /alive probes', () => {
  const rule = loadRules().find((r) => r.alert === 'vault-latency-p95');
  const f = toPayload(rule, 'production').condition.compositeQuery.queries[0].spec.filter.expression;
  assert.match(f, /http\.route != '\/alive'/);
});

test('the flood rule keeps its alternatives inside the service scope', () => {
  const rule = loadRules().find((r) => r.alert === 'vault-signin-flood');
  const f = toPayload(rule, 'production').condition.compositeQuery.queries[0].spec.filter.expression;
  assert.match(f, /deployment\.environment = 'production' AND \(.* OR .*\)$/);
});
