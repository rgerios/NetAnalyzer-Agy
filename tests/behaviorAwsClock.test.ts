import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildBehaviorReport } from '../server/behaviorEngine.ts';
import type { SyslogEvent } from '../shared/types.ts';

const intelStub = {
  lookup: () => ({ country: null, asn: null, asnOrg: null, threats: [] }),
  status: () => ({ ready: false }),
} as never;

const waf = (srcIp: string, zone: string, action = 'allow'): SyslogEvent =>
  ({ action, srcIp, srcZone: zone, dstIp: 'meu-acl', ingestedAt: new Date().toISOString(), timestamp: new Date().toISOString() }) as unknown as SyslogEvent;

describe('Behavior AWS: país do WAF quando o GeoIP não resolve', () => {
  it('usa o país informado pelo próprio log (inbound)', () => {
    const events = [waf('8.8.8.8', 'US'), waf('8.8.8.8', 'US', 'deny'), waf('1.1.1.1', 'AU')];
    const report = buildBehaviorReport({
      events,
      minutes: 15,
      intel: intelStub,
      origin: { country: 'US', ip: null, source: 'region' },
      dataSource: 'memory',
      truncated: false,
      inbound: true,
    });
    assert.deepEqual(report.countries.map((c) => c.code).sort(), ['AU', 'US']);
    assert.equal(report.countries.find((c) => c.code === 'US')?.blocked, 1);
    assert.equal(report.totals.unknownConnections, 0);
    assert.equal(report.ips.find((i) => i.ip === '8.8.8.8')?.country, 'US');
    assert.ok(report.flows.length > 0);
  });

  it('sem inbound (firewall) não inventa país', () => {
    const report = buildBehaviorReport({
      events: [waf('8.8.8.8', 'US')],
      minutes: 15,
      intel: intelStub,
      origin: { country: 'BR', ip: null, source: 'fallback' },
      dataSource: 'memory',
      truncated: false,
    });
    assert.equal(report.countries.length, 0);
  });
});
