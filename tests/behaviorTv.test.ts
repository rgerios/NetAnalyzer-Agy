import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { groupTvBlocks, mergeTvBlocks, nextTvVendor, trafficExposure } from '../src/utils/behaviorSignals.ts';
import type { BehaviorFlow, FirewallVendor } from '../shared/types.ts';

const flow = (at: string, patch: Partial<BehaviorFlow> = {}): BehaviorFlow => ({ at, country: 'US', blocked: true, threat: false, ...patch });

describe('Modo TV: rodízio', () => {
  const all: FirewallVendor[] = ['sonicwall', 'fortigate', 'aws'];
  it('dá a volta e pula os ambientes desmarcados', () => {
    assert.equal(nextTvVendor(all, [], 'sonicwall'), 'fortigate');
    assert.equal(nextTvVendor(all, [], 'aws'), 'sonicwall');
    assert.equal(nextTvVendor(all, ['fortigate'], 'sonicwall'), 'aws');
  });
  it('não troca quando não há outro ambiente', () => {
    assert.equal(nextTvVendor(['aws'], [], 'aws'), null);
    assert.equal(nextTvVendor(all, ['fortigate', 'aws'], 'sonicwall'), null);
  });
});

describe('Modo TV: últimos bloqueios', () => {
  it('ignora liberadas e bloqueios do período (horário só de animação)', () => {
    const out = mergeTvBlocks([], [
      flow('2026-12-23T10:00:00Z'),
      flow('2026-12-23T10:00:01Z', { blocked: false }),
      flow('2026-12-23T10:00:02Z', { fromPeriod: true }),
    ]);
    assert.deepEqual(out.map((b) => b.at), ['2026-12-23T10:00:00Z']);
  });
  it('não repete, ordena do mais novo e respeita o limite', () => {
    const first = mergeTvBlocks([], [flow('2026-12-23T10:00:00Z')]);
    const out = mergeTvBlocks(first, [flow('2026-12-23T10:00:00Z'), flow('2026-12-23T10:00:05Z'), flow('2026-12-23T10:00:03Z')], 2);
    assert.deepEqual(out.map((b) => b.at), ['2026-12-23T10:00:05Z', '2026-12-23T10:00:03Z']);
  });
});

it('exposição do tráfego não expõe nota numérica concorrente', () => {
  const e = trafficExposure(null);
  assert.equal(e.level, 'Sem dados');
  assert.equal('score' in e, false);
});

it('une bloqueios seguidos do mesmo país sem perder a ordem', () => {
  const b = mergeTvBlocks([], [
    flow('2026-12-23T10:00:04Z'),
    flow('2026-12-23T10:00:03Z', { threat: true }),
    flow('2026-12-23T10:00:02Z', { country: 'BR' }),
    flow('2026-12-23T10:00:01Z'),
  ]);
  assert.deepEqual(groupTvBlocks(b).map((x) => [x.country, x.count, x.threat]), [['US', 2, true], ['BR', 1, false], ['US', 1, false]]);
});
