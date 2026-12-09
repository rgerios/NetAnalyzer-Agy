import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { sampleFlows } from '../server/behaviorEngine.ts';

describe('amostra de conexões do mapa', () => {
  const make = (n: number, blockedEvery: number) =>
    Array.from({ length: n }, (_, i) => ({ ms: i, blocked: i % blockedEvery === 0, threat: false, country: 'BR', at: '' }));

  it('mantém todos os bloqueios raros (ex.: GeoIP do WAF) mesmo com muitas liberadas', () => {
    const recent = make(5000, 200); // 25 bloqueios em 5000
    const out = sampleFlows(recent, 500);
    assert.equal(out.length, 500);
    assert.equal(out.filter((f) => f.blocked).length, 25);
  });

  it('bloqueios ocupam no máximo metade e a saída fica em ordem de tempo', () => {
    const recent = make(5000, 2);
    const out = sampleFlows(recent, 500);
    assert.equal(out.length, 500);
    assert.equal(out.filter((f) => f.blocked).length, 250);
    assert.ok(out.every((f, i) => i === 0 || out[i - 1].ms <= f.ms));
  });

  it('não mexe quando cabe tudo', () => {
    const recent = make(100, 3);
    assert.equal(sampleFlows(recent, 500), recent);
  });
});
