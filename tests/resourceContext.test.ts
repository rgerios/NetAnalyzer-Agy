import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { buildResourceContext, type ResourceHistory } from '../server/resourceContext.ts';
import { buildSystemInstruction } from '../server/aiClient.ts';
import type { InterfaceTelemetry, LiveTelemetryStatus, MetricPoint } from '../server/types.ts';

const live: LiveTelemetryStatus = { source: 'snmp', at: '2026-12-23T18:00:00Z', cpuPercent: 42, memoryPercent: 61, activeConnections: 180000, rxMbps: 900, txMbps: 300, snmpEnabled: true, snmpError: null };
const point = (h: number, cpu: number | null, rx: number): MetricPoint => ({
  ts: new Date(Date.parse('2026-12-23T00:00:00Z') + h * 3_600_000).toISOString(),
  cpuPercent: cpu, memoryPercent: cpu, activeConnections: cpu, rxMbps: rx, txMbps: rx / 2,
  cpuPeakPercent: cpu === null ? null : cpu + 10, memoryPeakPercent: cpu, connectionsPeak: cpu, rxPeakMbps: rx + 50, txPeakMbps: rx / 2,
});
const history = (samples: MetricPoint[]): ResourceHistory => ({
  day: samples,
  periods: [{ label: 'Últimas 24 h', samples }],
  usage: [{ label: 'últimas 24 h', list: [{ name: 'X1', rxAvgMbps: 450, txAvgMbps: 100, rxPeakMbps: 900, txPeakMbps: 200, rxBytes: 4e12, txBytes: 1e12, points: [] }] }],
});
const ifaces = [{ name: 'X1', zone: 'WAN', linkSpeedMbps: 1000 }] as unknown as InterfaceTelemetry[];

describe('consumo e recursos no contexto da IA', () => {
  it('traz leitura atual, média, pico, hora a hora e uso do link', () => {
    const ctx = buildResourceContext(live, ifaces, history([point(1, 20, 100), point(2, 40, 300)]));
    assert.match(ctx, /Leitura atual \(SNMP, .*CPU 42% \| Memória 61% \| Conexões 180000/);
    assert.match(ctx, /- CPU: média 30%, pico 50% em /);
    assert.match(ctx, /- WAN entrada: média 200 Mbps, pico 350 Mbps/);
    assert.match(ctx, /X1 \(WAN\): entrada 450\/900 \| saída 100\/200 \| volume estimado 5000 GB \| pico = 90% do link de 1000 Mbps/);
    assert.equal((ctx.match(/CPU \d+\/\d+%/g) ?? []).length, 2);
    assert.ok(!ctx.includes('Sem leitura de'));
  });

  it('sem SNMP ou sem histórico, diz o que falta em vez de mostrar zero', () => {
    const off = { ...live, source: 'api' as const, cpuPercent: null, memoryPercent: null, activeConnections: null, snmpEnabled: false };
    const ctx = buildResourceContext(off, ifaces, history([point(1, null, 100)]));
    assert.match(ctx, /Sem leitura de: CPU, Memória, Conexões ativas\. A leitura por SNMP não está ativa/);
    assert.ok(!/CPU 0|NaN/.test(ctx));
    assert.match(buildResourceContext(off, ifaces, null), /histórico de consumo não pôde ser lido/);
  });

  it('as instruções dos firewalls cobrem recursos; as da AWS não', () => {
    assert.match(buildSystemInstruction('sonicwall', ''), /consumo e recursos/);
    assert.ok(!buildSystemInstruction('aws', '').includes('consumo e recursos'));
  });
});
