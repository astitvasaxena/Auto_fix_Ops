import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mergedContentLabel, runStageInfo } from '../lib/pipeline.mjs';
import { STAGES, pipelineStates, runSteps, blockedText, failureInfo, stabilityProgress } from '../lib/pipeline.mjs';

const at = (key) => STAGES.findIndex((s) => s.key === key);
const tl = (...statuses) => statuses.map((status) => ({ status, timestamp: '2026-10-31T00:00:00' }));

test('nothing is completed without an incident', () => {
  assert.ok(pipelineStates(null).every((s) => s === 'idle'));
});

test('alertmanager incident at DIAGNOSED: diagnosis done, policy active, later stages idle', () => {
  const s = pipelineStates({ status: 'DIAGNOSED', source: 'alertmanager', status_timeline: tl('CONTEXT_BUILT', 'DIAGNOSED') });
  assert.deepEqual(s.slice(0, at('diagnosis') + 1), Array(at('diagnosis') + 1).fill('completed'));
  assert.equal(s[at('policy')], 'active');
  assert.equal(s[at('remediation')], 'idle');
  assert.equal(s[at('verification')], 'idle');
});

test('chaos-injected incidents never claim Prometheus/AlertManager ran', () => {
  const s = pipelineStates({ status: 'INGESTED', source: 'chaos_injection', status_timeline: [] });
  assert.equal(s[at('prometheus')], 'skipped');
  assert.equal(s[at('alertmanager')], 'skipped');
  assert.equal(s[at('api')], 'completed');
  assert.equal(s[at('context')], 'active');
});

test('failure is shown where it happened, not as a finished pipeline', () => {
  const s = pipelineStates({ status: 'FAILED', source: 'alertmanager', status_timeline: tl('CONTEXT_BUILT', 'FAILED') });
  assert.equal(s[at('diagnosis')], 'failed');
  assert.equal(s[at('policy')], 'idle');
  assert.equal(s[at('verification')], 'idle');
});

test('PENDING_PR_MERGE alone does not mark remediation completed; a deployed run does', () => {
  const inc = { status: 'PENDING_PR_MERGE', source: 'alertmanager',
    status_timeline: tl('CONTEXT_BUILT', 'DIAGNOSED', 'POLICY_APPROVED', 'REMEDIATING', 'PENDING_PR_MERGE') };
  assert.equal(pipelineStates(inc)[at('remediation')], 'active');
  assert.equal(pipelineStates(inc, { stage: 'PR_OPEN' })[at('remediation')], 'active');
  const s = pipelineStates(inc, { stage: 'VERIFYING' });
  assert.equal(s[at('remediation')], 'completed');
  assert.equal(s[at('verification')], 'active');
});

test('verified resolution completes every stage; a manual close does not', () => {
  const full = pipelineStates({ status: 'RESOLVED', source: 'alertmanager',
    status_timeline: tl('CONTEXT_BUILT', 'DIAGNOSED', 'POLICY_APPROVED', 'REMEDIATING', 'PENDING_PR_MERGE', 'VERIFIED', 'RESOLVED') });
  assert.ok(full.every((x) => x === 'completed'));
  const manual = pipelineStates({ status: 'RESOLVED', source: 'alertmanager',
    status_timeline: tl('CONTEXT_BUILT', 'DIAGNOSED', 'ESCALATED', 'RESOLVED') });
  assert.equal(manual[at('policy')], 'warning');
  assert.equal(manual[at('remediation')], 'skipped');
  assert.equal(manual[at('verification')], 'skipped');
});

test('run steps follow backend evidence only', () => {
  assert.ok(runSteps(null).every((s) => s.state === 'idle'));
  const blocked = runSteps({ stage: 'APPROVED', blocked_code: 'GITHUB_NOT_CONFIGURED', final: false, github: null });
  assert.deepEqual(blocked.map((s) => s.state), ['completed', 'warning', 'idle', 'idle', 'idle']);
  const merged = runSteps({ stage: 'READY_TO_DEPLOY', final: false,
    github: { pr_number: 4, merged: true, merged_content_matches: true } });
  assert.deepEqual(merged.map((s) => s.state), ['completed', 'completed', 'completed', 'active', 'idle']);
  const rolledBack = runSteps({ stage: 'ROLLED_BACK', final: true, github: { mode: 'skipped' },
    deployment: { patched: true, rollout: { returncode: 0 } }, verification: { result: 'FAILED' } });
  assert.deepEqual(rolledBack.map((s) => s.state), ['completed', 'skipped', 'skipped', 'completed', 'failed']);
  const rejected = runSteps({ stage: 'REJECTED', final: true });
  assert.equal(rejected[0].state, 'failed');
});

test('blocked reasons are explained and stability progress is bounded', () => {
  assert.match(blockedText('DEPLOY_DISABLED'), /DEPLOY_MODE=kubectl/);
  assert.equal(blockedText(null), '');
  // Deployment needs an explicit per-run authorization; the text never tells anyone to switch to ACTIVE.
  for (const code of ['DEPLOY_AUTHORIZATION_REQUIRED', 'DEPLOY_AUTHORIZATION_USED', 'DEPLOY_AUTHORIZATION_EXPIRED',
    'DEPLOY_AUTHORIZATION_INVALID', 'SHADOW_MODE']) {
    assert.match(blockedText(code), /authorization/);
    assert.doesNotMatch(blockedText(code), /to ACTIVE to deploy|SHADOW_MODE=false/);
  }
  const run = { verification: { stable_since: '2026-10-31T00:00:00Z', stabilization_s: 60 } };
  assert.equal(stabilityProgress(run, Date.parse('2026-10-31T00:00:30Z')), 0.5);
  assert.equal(stabilityProgress(run, Date.parse('2026-10-31T00:05:00Z')), 1);
  assert.equal(stabilityProgress({}), 0);
});

test('chaos mode and escalated remediation are shown from backend data only', async () => {
  const { chaosMode, CHAOS_FAULTS } = await import('../lib/pipeline.mjs');
  assert.equal(chaosMode(null), 'local');
  assert.equal(chaosMode({ chaos_enabled: true, evidence: { available: false } }), 'local');
  assert.equal(chaosMode({ chaos_enabled: true, evidence: { available: true } }), 'kubernetes');
  assert.deepEqual(CHAOS_FAULTS.map((f) => f.id), ['memory_leak', 'cpu_spike', 'crash_loop']);
  const inc = { status: 'ESCALATED', source: 'alertmanager',
    status_timeline: tl('CONTEXT_BUILT', 'DIAGNOSED', 'POLICY_APPROVED', 'REMEDIATING', 'PENDING_PR_MERGE', 'ESCALATED') };
  const rolledBack = pipelineStates(inc, { stage: 'ROLLED_BACK', final: true, deployment: { patched: true } });
  assert.equal(rolledBack[at('remediation')], 'completed');
  assert.equal(rolledBack[at('verification')], 'failed');
  const noPr = pipelineStates(inc, { stage: 'FAILED', final: true, deployment: null });
  assert.equal(noPr[at('remediation')], 'failed');
  assert.equal(pipelineStates({ ...inc, status_timeline: tl('DIAGNOSED', 'ESCALATED') })[at('policy')], 'warning');
});

test('Kubernetes target badge and CI status come only from backend data', async () => {
  const { podHealth, ciInfo } = await import('../lib/pipeline.mjs');
  assert.equal(podHealth(null).label, 'UNKNOWN');
  assert.equal(podHealth({ available: false }).label, 'UNKNOWN');
  assert.equal(podHealth({ available: true, summary: { crash_loop: true, pods: 1, ready_pods: 0 } }).label, 'CRASHLOOPBACKOFF');
  assert.equal(podHealth({ available: true, summary: { crash_loop: false, pods: 1, ready_pods: 1 } }).label, 'HEALTHY');
  assert.equal(podHealth({ available: true, summary: { crash_loop: false, pods: 1, ready_pods: 0 } }).label, 'NOT READY');
  assert.equal(ciInfo({}), null);
  assert.equal(ciInfo({ ci_status: 'failure' }).icon, '❌');
  assert.equal(ciInfo({ ci_status: 'success' }).label, 'success');
});

test('a failed run shows the step that failed and the backend reason (incident 57c58d94)', () => {
  const run = {
    stage: 'FAILED', final: true, blocked_code: null, github: null,
    failure: { step: 'pr', event: 'PR_FAILED', code: 'BASE_CHANGED',
      detail: 'the manifest on the PR base branch demo/crashloop-base is not the one the proposal was validated against' },
  };
  assert.deepEqual(runSteps(run).map((s) => s.state), ['completed', 'failed', 'idle', 'idle', 'idle']);
  const info = failureInfo(run);
  assert.equal(info.stepLabel, 'GitHub pull request');
  assert.equal(info.code, 'BASE_CHANGED');
  assert.match(info.text, /Nothing was pushed/);
  assert.match(info.detail, /demo\/crashloop-base/);
  // CI failure after merge: the merge step failed, the PR step completed.
  const ci = { stage: 'FAILED', final: true, github: { pr_number: 21, merged: true, merged_content_matches: true },
    failure: { step: 'merge', event: 'CI_FAILED', code: 'CI_FAILED', detail: '' } };
  assert.deepEqual(runSteps(ci).map((s) => s.state), ['completed', 'completed', 'failed', 'idle', 'idle']);
  assert.match(failureInfo(ci).text, /GitHub Actions failed/);
  // A run that is only waiting, or finished well, has no failure to show.
  assert.equal(failureInfo({ stage: 'APPROVED', final: false, blocked_code: 'GITHUB_API_ERROR' }), null);
  assert.equal(failureInfo({ stage: 'RESOLVED', final: true, failure: null }), null);
  assert.equal(failureInfo(null), null);
});

test('the CPU spike is described by what is measured, never by the injection', () => {
  return import('../lib/pipeline.mjs').then(({ CHAOS_FAULTS }) => {
    const cpu = CHAOS_FAULTS.find((f) => f.id === 'cpu_spike');
    assert.match(cpu.kubernetes.outcome, /TargetAppCPUStarved/);
    assert.doesNotMatch(cpu.local.outcome, /ChaosInjection incident/);
  });
});

test('a merged PR waiting for CI is not shown as differing or as waiting for merge', () => {
  const waiting = { stage: 'PR_OPEN', github: { pr_number: 27, merged: true, ci_status: 'pending' } };
  assert.equal(mergedContentLabel(waiting.github), 'content check after CI');
  assert.equal(runStageInfo(waiting).label, 'PULL REQUEST MERGED — WAITING FOR CI');
  assert.equal(mergedContentLabel({ merged: true, merged_content_matches: true }), 'content matches');
  assert.equal(mergedContentLabel({ merged: true, merged_content_matches: false }), 'content DIFFERS');
  assert.equal(mergedContentLabel({ merged: false }), null);
  assert.equal(runStageInfo({ stage: 'PR_OPEN', github: { merged: false } }).label, 'PULL REQUEST OPEN — WAITING FOR MERGE');
  assert.equal(runStageInfo(null), null);
});
