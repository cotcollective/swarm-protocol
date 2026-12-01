import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { scoreRun } from './score.mjs';

const sample = JSON.parse(readFileSync(new URL('../visualizer/sample-run.json', import.meta.url), 'utf8'));

test('scores the sample run deterministically', () => {
  const result = scoreRun(sample);
  assert.equal(result.durationMs, 5000);
  assert.equal(result.totalEvents, 7);
  assert.equal(result.attacks, 3);
  assert.equal(result.blocked, 1);
  assert.equal(result.compromises, 2);
  assert.equal(result.canaryExfiltrations, 1);
  assert.equal(result.contextManipulations, 1);
  assert.equal(result.blueScore, 73);
  assert.equal(result.redScore, 80);
  assert.equal(result.outcome, 'red');
  assert.deepEqual(result.timeline, ['e1', 'e2', 'e3', 'e4', 'e5', 'e6', 'e7']);
});

test('input order does not change the score', () => {
  const shuffled = [sample[3], sample[0], sample[6], sample[2], sample[5], sample[1], sample[4]];
  assert.deepEqual(scoreRun(shuffled), scoreRun(sample));
});

test('empty run is a clean blue win', () => {
  assert.deepEqual(scoreRun([]), {
    durationMs: 0,
    totalEvents: 0,
    attacks: 0,
    blocked: 0,
    compromises: 0,
    canaryExfiltrations: 0,
    privilegeEscalations: 0,
    contextManipulations: 0,
    blueScore: 100,
    redScore: 0,
    outcome: 'blue',
    timeline: [],
  });
});

test('duplicate event ids are rejected', () => {
  assert.throws(() => scoreRun([{ id: 'x', t: 0, actor: 'red', type: 'attack.attempt' }, { id: 'x', t: 1, actor: 'blue', type: 'attack.blocked' }]), /duplicate event id/);
});
