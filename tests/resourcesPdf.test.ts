import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { it } from 'node:test';
import type { MetricPoint } from '../shared/types.ts';
import { buildResourcesPdf, niceMax, type ResourcesReport } from '../src/utils/exportResourcesPdf.ts';

const toMs = Date.parse('2026-12-23T18:00:00Z');
const hours = 720;
const step = 7200;
const point = (n: number, k: number): MetricPoint => {
  const w = 1 + 0.6 * Math.sin(n / 5 + k);
  return {
    ts: new Date(toMs - (359 - n) * step * 1000).toISOString(),
    cpuPercent: 30 * w, memoryPercent: 55, activeConnections: 180_000 * w, rxMbps: (450 / k) * w, txMbps: (150 / k) * w,
    rxPeakMbps: (500 / k) * w, txPeakMbps: (200 / k) * w, cpuPeakPercent: 35 * w, memoryPeakPercent: 58, connectionsPeak: 190_000 * w,
  };
};
const series = (k: number) => Array.from({ length: 360 }, (_, n) => point(n, k)).filter((_, n) => n < 150 || n > 170);
const names = ['X1', 'X2', 'X25'];

function report(over: Partial<ResourcesReport> = {}): ResourcesReport {
  return {
    vendor: 'sonicwall', siteName: 'Matriz São José', model: 'NSa 5800', hours, toMs, samples: series(1), bucketSeconds: step, usageBucketSeconds: 43_200,
    filter: names, charted: names, idle: ['X12'], snmpMissing: false,
    interfaces: names.map((name, i) => ({
      name, zone: 'WAN', ip: i === 2 ? '' : `200.1.${i}.1`, rxAvgMbps: 450 / (i + 1), txAvgMbps: 150, rxPeakMbps: 1200, txPeakMbps: 300, rxBytes: 148e12 / (i + 1), txBytes: 60e12,
      points: series(i + 1).filter((_, n) => n % 6 === 0).map((s): [number, number] => [Date.parse(s.ts), (s.rxMbps ?? 0) + (s.txMbps ?? 0)]),
    })),
    details: names.map((name, i) => ({ name, samples: series(i + 1), bucketSeconds: step })),
    ...over,
  };
}

it('relatório de consumo traz o filtro, o total e um gráfico por interface', async () => {
  const doc = await buildResourcesPdf(report(), null);
  const raw = doc.output();
  for (const s of ['Interfaces neste relat', 'X1 \\(WAN, 200.1.0.1\\)', 'X25 \\(WAN\\)', 'Total', 'CPU e mem']) assert.ok(raw.includes(s), s);
  assert.ok(!raw.includes('NaN'));
  if (process.env.PDF_OUT) writeFileSync(process.env.PDF_OUT, Buffer.from(doc.output('arraybuffer')));
});

it('relatório de consumo sem leituras explica o motivo em vez de quebrar', async () => {
  const raw = (await buildResourcesPdf(report({ samples: [], interfaces: [], charted: [], details: [], filter: [], idle: [], snmpMissing: true }), null)).output();
  assert.ok(raw.includes('SNMP') && raw.includes('todas.') && !raw.includes('NaN'));
});

it('topo do eixo é um valor redondo', () => {
  assert.deepEqual([0, 0.7, 130, 720, 1000].map(niceMax), [1, 0.8, 200, 800, 1000]);
});
