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

import { periodBlockFlows } from '../server/behaviorEngine.ts';

describe('bloqueios do período no mapa', () => {
  const batch = Array.from({ length: 200 }, (_, i) => ({ at: new Date(1_700_000_000_000 + i * 1000).toISOString(), blocked: false }));
  const countries = [
    { code: 'BR', blocked: 6829 },
    { code: 'US', blocked: 102 },
    { code: 'GE', blocked: 8 },
    { code: 'FR', blocked: 0 },
  ];

  it('todo país com bloqueio aparece, proporcional, dentro do intervalo do lote', () => {
    const out = periodBlockFlows(countries, batch, 0);
    const codes = new Set(out.map((f) => f.country));
    assert.ok(codes.has('BR') && codes.has('US') && codes.has('GE'));
    assert.ok(!codes.has('FR'));
    assert.ok(out.every((f) => f.blocked && f.fromPeriod));
    assert.ok(out.filter((f) => f.country === 'BR').length > out.filter((f) => f.country === 'US').length);
    const lo = Date.parse(batch[0].at);
    const hi = Date.parse(batch[batch.length - 1].at);
    assert.ok(out.every((f) => Date.parse(f.at) >= lo && Date.parse(f.at) <= hi));
  });

  it('não acrescenta nada quando o lote já tem bloqueios suficientes ou não houve bloqueio', () => {
    assert.equal(periodBlockFlows(countries, batch, 25).length, 0);
    assert.equal(periodBlockFlows([{ code: 'BR', blocked: 0 }], batch, 0).length, 0);
  });
});
