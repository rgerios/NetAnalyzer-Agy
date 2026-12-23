import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import snmp from 'net-snmp';
import { applyLiveReading, bucketMetrics, LiveSiteTelemetry, metricBucketSeconds, sampleFromReading } from '../server/liveTelemetry.ts';
import { normalizeIfName, readSonicWallSnmp } from '../server/snmpClient.ts';
import { fillTimeline } from '../src/utils/metricTimeline.ts';
import type { FirewallSiteRecord } from '../server/types.ts';

const T0 = Date.parse('2026-12-23T18:00:00Z');
const base = (sec: number, cpu: number | null = null) => ({ atMs: T0 + sec * 1000, cpuPercent: cpu, memoryPercent: null, activeConnections: null, maxConnections: null });
const iface = (name: string, role: string, rxBytes = 1) => ({ name, zone: 'WAN', ip: '-', linkStatus: 'up', linkSpeedMbps: 1000, rxMbps: 0, txMbps: 0, rxBytes, txBytes: 1, rxErrors: 0, txErrors: 0, utilizationPercent: 0, role });
const site = () => ({ appliance: { cpuPercent: null }, telemetry: { interfaces: [iface('X1', 'wan-primary'), iface('X9', 'wan-primary', 0), iface('X0', 'internal')], vpns: [], licenses: [] } }) as unknown as FirewallSiteRecord;

describe('leitura contínua do firewall', () => {
  it('calcula a banda pela diferença dos contadores e grava a média do minuto', () => {
    const live = new LiveSiteTelemetry();
    const c = (rx: number) => [{ name: 'X1', rxBytes: rx, txBytes: 0, up: true, speedMbps: 500 }, { name: 'X9', rxBytes: 0, txBytes: 0, up: false }, { name: 'X0', rxBytes: rx, txBytes: 0 }];
    assert.equal(live.push('snmp', base(0, 10), c(0)).rates, null);
    live.push('snmp', base(10, 20), c(125_000_000)); // 100 Mbps
    live.push('snmp', base(20, 30), c(125_000_000 + 375_000_000)); // 300 Mbps
    const minute = live.flush(T0 + 60_000)!;
    assert.deepEqual(minute.rates!.get('X1'), { rx: 200, tx: 0 });
    assert.equal(minute.cpuPercent, 20);
    assert.equal(live.flush(T0 + 61_000), null);
    const s = site();
    applyLiveReading(s, minute);
    const [x1, x9] = s.telemetry.interfaces;
    assert.equal(x1.utilizationPercent, 40);
    assert.equal(x9.linkStatus, 'up', 'porta sem uso não vira alerta de link caído');
    const sample = sampleFromReading(s, minute);
    assert.equal(sample.wanRxMbps, 200);
    assert.deepEqual(sample.ifaces, { X1: [200, 0], X0: [200, 0] });
  });

  it('não inventa taxa após reinício, pausa longa ou troca de fonte, e trata contador de 32 bits', () => {
    const live = new LiveSiteTelemetry();
    const c = (rx: number, wraps = false) => [{ name: 'X1', rxBytes: rx, txBytes: 0, wraps }];
    live.push('snmp', base(0), c(1000));
    assert.equal(live.push('snmp', base(10), c(5)).rates!.has('X1'), false);
    assert.equal(live.push('snmp', base(5000), c(1e12)).rates, null);
    assert.equal(live.push('api', base(5010), c(1e12)).rates, null);
    live.push('snmp', base(5020), c(2 ** 32 - 625_000, true));
    assert.equal(live.push('snmp', base(5030), c(625_000, true)).rates!.get('X1')!.rx, 1);
  });

  it('agrupa por período e deixa vazio onde a coleta parou', () => {
    assert.deepEqual([1, 24, 168, 720].map(metricBucketSeconds), [60, 300, 1800, 7200]);
    const m = (min: number, rx: number) => ({ ts: new Date(T0 + min * 60_000).toISOString(), cpuPercent: null, memoryPercent: null, activeConnections: null, wanRxMbps: rx, wanTxMbps: 0 });
    const pts = bucketMetrics([m(0, 0), m(5, 10), m(6, 30), m(60, 50)], 300, null);
    assert.deepEqual(pts.map((p) => [p.rxMbps, p.rxPeakMbps]), [[null, null], [20, 30], [50, 50]]);
    const rows = fillTimeline(pts, 300);
    assert.equal(rows.length, 4);
    assert.equal(rows[2].rx, null);
  });

  it('padroniza o nome das interfaces', () => {
    assert.deepEqual(['X1', 'X24-V109', 'X24:V109 (LAN)', 'SonicWALL (X3)', 'MGMT'].map(normalizeIfName), ['X1', 'X24:V109', 'X24:V109', 'X3', 'MGMT']);
  });
});

describe('SNMP contra um agente de verdade', () => {
  const start = (port: number) => {
    const agent = snmp.createAgent({ port, address: '127.0.0.1', disableAuthorization: false } as never, () => undefined) as any;
    const S = snmp as any;
    const mib = agent.getMib();
    const FW = '1.3.6.1.4.1.8741.1.3.1';
    [[1, 'max', 1000], [2, 'cur', 250], [3, 'cpu', 37], [4, 'ram', 61]].forEach(([n, name, v]) => {
      agent.registerProvider({ name, type: S.MibProviderType.Scalar, oid: `${FW}.${n}`, scalarType: S.ObjectType.Gauge, maxAccess: S.MaxAccess['read-only'] });
      mib.setScalarValue(name, v);
    });
    const table = (name: string, oid: string, cols: Array<[number, number]>, row: unknown[]) => {
      agent.registerProvider({
        name, type: S.MibProviderType.Table, oid, maxAccess: S.MaxAccess['not-accessible'],
        tableColumns: [{ number: 999, name: `${name}Idx`, type: S.ObjectType.Integer, maxAccess: S.MaxAccess['read-only'] }, ...cols.map(([number, type]) => ({ number, name: `${name}${number}`, type, maxAccess: S.MaxAccess['read-only'] }))],
        tableIndex: [{ columnName: `${name}Idx` }],
      });
      mib.addTableRow(name, row);
    };
    const c64 = (n: number) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
    table('ifEntry', '1.3.6.1.2.1.2.2.1', [[8, S.ObjectType.Integer]], [1, 1]);
    table('ifXEntry', '1.3.6.1.2.1.31.1.1.1', [[1, S.ObjectType.OctetString], [6, S.ObjectType.Counter64], [10, S.ObjectType.Counter64], [15, S.ObjectType.Gauge]], [1, 'X1', c64(19_692_596_345_216), c64(16_036_033_128_443), 1000]);
    const auth = agent.getAuthorizer();
    auth.addCommunity('teste');
    auth.addUser({ name: 'leitor', level: S.SecurityLevel.authPriv, authProtocol: S.AuthProtocols.sha, authKey: 'senha-auth-1', privProtocol: S.PrivProtocols.aes, privKey: 'senha-priv-1' });
    return agent;
  };

  it('lê por v2c e v3 com criptografia, inclusive contadores de 64 bits', async () => {
    const agent = start(16161);
    try {
      for (const p of [
        { version: '2c' as const, community: 'teste' },
        { version: '3' as const, user: 'leitor', level: 'authPriv' as const, authProtocol: 'sha' as const, authKey: 'senha-auth-1', privProtocol: 'aes' as const, privKey: 'senha-priv-1' },
      ]) {
        const r = await readSonicWallSnmp({ host: '127.0.0.1', port: 16161, ...p });
        assert.deepEqual([r.cpuPercent, r.memoryPercent, r.activeConnections, r.maxConnections], [37, 61, 250, 1000]);
        assert.deepEqual(r.interfaces, [{ name: 'X1', up: true, speedMbps: 1000, rxBytes: 19_692_596_345_216, txBytes: 16_036_033_128_443, wraps: false }]);
      }
    } finally {
      agent.close();
    }
  });

  it('explica em português quando o firewall não responde', async () => {
    await assert.rejects(readSonicWallSnmp({ host: '127.0.0.1', port: 16199, version: '2c', community: 'x' }), /SNMP/);
  });
});
