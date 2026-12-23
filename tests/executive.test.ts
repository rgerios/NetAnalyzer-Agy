import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { buildExecutiveSummary, toExecutiveEnv } from '../src/utils/executive.ts';
import type { AuditOverview, BehaviorReport } from '../shared/types.ts';

const overview = (patch: Record<string, unknown> = {}) =>
  ({
    activeSite: { name: 'Recife' },
    sites: [{}],
    appliance: { dataSource: 'api' },
    totalSyslogs: 100,
    rulesSummary: { total: 10, active: 10, unused: 0, shadowed: 0, disabled: 0, overpermissive: 0 },
    natsSummary: { total: 5, active: 5, unused: 0, disabled: 0, orphaned: 0 },
    alerts: [],
    hourlyLogVolume: [
      { hourLabel: '09:00', total: 10, allow: 8, blocked: 2 },
      { hourLabel: '10:00', total: 10, allow: 5, blocked: 5 },
    ],
    udpStatus: { running: true, port: 5514, lastPacketAt: 'x' },
    ...patch,
  }) as unknown as AuditOverview;
const behavior = (blocked: number, code = 'US') =>
  ({ totals: { connections: 100, blocked, countries: 1, threatConnections: 1, unknownConnections: 0 }, countries: [{ code, blocked }, { code: 'ZZ', blocked: 0 }] }) as unknown as BehaviorReport;
const alerts = (n: number, category: string, severity = 'critical') => Array.from({ length: n }, (_, i) => ({ id: `${category}${i}`, category, severity }));

describe('resumo executivo', () => {
  it('soma bloqueios, países e horas dos ambientes e acha o pico', () => {
    const s = buildExecutiveSummary([toExecutiveEnv('sonicwall', overview(), behavior(30)), toExecutiveEnv('aws', overview(), behavior(5))]);
    assert.equal(s.blocked, 35);
    assert.equal(s.connections, 200);
    assert.deepEqual(s.countries, [{ code: 'US', blocked: 35 }]);
    assert.deepEqual(s.peak, { hourLabel: '10:00', blocked: 10 });
    assert.match(s.headline, /Todos os ambientes estão em boa situação/);
    assert.equal(s.actions.length, 0);
  });

  it('agrupa alertas por assunto, crítico primeiro, com recomendação, e respeita o limite', () => {
    const env = toExecutiveEnv(
      'sonicwall',
      overview({ alerts: [...alerts(6, 'vpn', 'warning'), ...alerts(5, 'ips')], rulesSummary: { total: 10, active: 5, unused: 3, shadowed: 1, disabled: 1, overpermissive: 2 } }),
      null
    );
    const s = buildExecutiveSummary([env], 3);
    assert.equal(s.actions[0].title, '5 origens com tentativas de ataque');
    assert.ok(s.actions.every((a) => a.recommendation && a.why));
    assert.equal(s.actions.length, 3);
    assert.ok(s.totalActions > 3);
    assert.deepEqual(s.missingTraffic, ['sonicwall']);
    assert.equal(s.headline, 'O ambiente está em situação crítica.');
  });

  it('avisa quando as regras não foram lidas (AWS não tem regras) e identifica amostra', () => {
    const noRules = overview({ rulesSummary: { total: 0, active: 0, unused: 0, shadowed: 0, disabled: 0, overpermissive: 0 }, appliance: { dataSource: 'sample' } });
    const fw = toExecutiveEnv('sonicwall', noRules, null);
    assert.equal(fw.partial, true);
    assert.equal(fw.sample, true);
    assert.equal(buildExecutiveSummary([fw]).actions[0].key, 'sonicwall:partial');
    assert.equal(toExecutiveEnv('aws', noRules, null).partial, false);
  });

  it('junta o mesmo assunto de ambientes diferentes e ignora país desconhecido', () => {
    const s = buildExecutiveSummary([
      toExecutiveEnv('sonicwall', overview({ alerts: alerts(1, 'ips') }), behavior(9, 'XX')),
      toExecutiveEnv('aws', overview({ alerts: alerts(4, 'ips', 'warning') }), behavior(3, 'BR')),
    ]);
    assert.equal(s.actions.length, 1);
    assert.equal(s.actions[0].count, 5);
    assert.equal(s.actions[0].severity, 'critical');
    assert.deepEqual(s.actions[0].vendors, ['aws', 'sonicwall']);
    assert.deepEqual(s.countries.map((c) => c.code), ['BR']);
    assert.equal(s.blocked, 12);
  });

  it('separa ataque já bloqueado de máquina interna suspeita', () => {
    const s = buildExecutiveSummary([
      toExecutiveEnv('sonicwall', overview({ alerts: [{ id: 'ips-contained', category: 'ips', severity: 'warning' }, { id: 'ips-internal-10.0.0.9', category: 'ips', severity: 'critical' }] }), null),
    ]);
    assert.deepEqual(s.actions.map((a) => [a.key, a.severity]), [['alert:ips-internal', 'critical'], ['alert:ips-contained', 'medium']]);
  });
});
