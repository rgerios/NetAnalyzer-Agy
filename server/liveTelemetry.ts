import type { FirewallSiteRecord } from './types.ts';
import type { InterfaceUsage, MetricPoint, MetricSample } from '../shared/types.ts';
import type { SnmpReading } from './snmpClient.ts';

export interface CounterReading {
  name: string;
  rxBytes: number;
  txBytes: number;
  up?: boolean;
  speedMbps?: number;
  wraps?: boolean;
}

export interface LiveReading {
  source: 'snmp' | 'api';
  atMs: number;
  cpuPercent: number | null;
  memoryPercent: number | null;
  activeConnections: number | null;
  maxConnections: number | null;
  /** Mbps por interface; nulo na primeira leitura, que só serve de base. */
  rates: Map<string, { rx: number; tx: number }> | null;
  links: Map<string, { up?: boolean; speedMbps?: number }>;
}

const STORE_EVERY_MS = 60_000;
const FRESH_MS = 3 * 60_000;
const MAX_MBPS = 400_000;
const round = (n: number, d = 2) => Number(n.toFixed(d));

export function averageOf(values: Array<number | null>): number | null {
  const ok = values.filter((v): v is number => v !== null);
  return ok.length === 0 ? null : ok.reduce((a, b) => a + b, 0) / ok.length;
}

/** Transforma contadores acumulados em taxa e junta as leituras em uma média por minuto. */
export class LiveSiteTelemetry {
  private previous: { source: string; atMs: number; counters: Map<string, CounterReading> } | null = null;
  private pending: LiveReading[] = [];
  private lastStoredMs = 0;
  last: LiveReading | null = null;
  /** Última média de um minuto: é ela que alimenta a tela de interfaces e os alertas. */
  minute: LiveReading | null = null;

  push(source: 'snmp' | 'api', base: Omit<SnmpReading, 'interfaces'>, counters: CounterReading[]): LiveReading {
    const prev = this.previous?.source === source ? this.previous : null;
    const seconds = prev ? (base.atMs - prev.atMs) / 1000 : 0;
    let rates: LiveReading['rates'] = null;
    // Depois de uma pausa longa a média esconderia o que aconteceu no meio: recomeça a contagem
    if (prev && seconds >= 1 && seconds <= 600) {
      rates = new Map();
      for (const c of counters) {
        const p = prev.counters.get(c.name);
        if (!p) continue;
        const rx = rate(p.rxBytes, c.rxBytes, seconds, c.wraps);
        const tx = rate(p.txBytes, c.txBytes, seconds, c.wraps);
        if (rx !== null && tx !== null) rates.set(c.name, { rx, tx });
      }
    }
    this.previous = { source, atMs: base.atMs, counters: new Map(counters.map((c) => [c.name, c])) };
    const reading: LiveReading = {
      source,
      atMs: base.atMs,
      cpuPercent: base.cpuPercent,
      memoryPercent: base.memoryPercent,
      activeConnections: base.activeConnections,
      maxConnections: base.maxConnections,
      rates,
      links: new Map(counters.map((c) => [c.name, { up: c.up, speedMbps: c.speedMbps }])),
    };
    this.last = reading;
    this.pending.push(reading);
    return reading;
  }

  /** Média do último minuto, quando já passou um minuto desde a anterior. */
  flush(nowMs: number): LiveReading | null {
    if (this.pending.length === 0 || nowMs - this.lastStoredMs < STORE_EVERY_MS - 2000) return null;
    const list = this.pending;
    const newest = list[list.length - 1];
    const withRates = list.filter((r) => r.rates !== null);
    let rates: LiveReading['rates'] = null;
    if (withRates.length > 0) {
      rates = new Map();
      for (const name of new Set(withRates.flatMap((r) => [...r.rates!.keys()]))) {
        const got = withRates.flatMap((r) => r.rates!.get(name) ?? []);
        rates.set(name, {
          rx: round(averageOf(got.map((g) => g.rx)) ?? 0),
          tx: round(averageOf(got.map((g) => g.tx)) ?? 0),
        });
      }
    }
    const avg = (pick: (r: LiveReading) => number | null, d = 0) => {
      const v = averageOf(list.map(pick));
      return v === null ? null : round(v, d);
    };
    this.pending = [];
    this.lastStoredMs = nowMs;
    this.minute = {
      ...newest,
      cpuPercent: avg((r) => r.cpuPercent, 1),
      memoryPercent: avg((r) => r.memoryPercent, 1),
      activeConnections: avg((r) => r.activeConnections),
      rates,
    };
    return this.minute;
  }

  isFresh(nowMs: number): boolean {
    return this.minute !== null && nowMs - this.minute.atMs < FRESH_MS;
  }
}

function rate(before: number, after: number, seconds: number, wraps?: boolean): number | null {
  let delta = after - before;
  if (delta < 0 && wraps) delta += 2 ** 32;
  // Contador menor que antes: o firewall reiniciou
  if (delta < 0) return null;
  const mbps = (delta * 8) / seconds / 1e6;
  return mbps > MAX_MBPS ? null : round(mbps);
}

/** Leva a média do minuto para os dados do firewall mostrados no painel. */
export function applyLiveReading(site: FirewallSiteRecord, r: LiveReading): void {
  site.appliance = {
    ...site.appliance,
    cpuPercent: r.cpuPercent === null ? site.appliance.cpuPercent : Math.round(r.cpuPercent),
    memoryPercent: r.memoryPercent === null ? site.appliance.memoryPercent : Math.round(r.memoryPercent),
    activeConnections: r.activeConnections ?? site.appliance.activeConnections,
    maxConnections: r.maxConnections ?? site.appliance.maxConnections,
  };
  site.telemetry = {
    ...site.telemetry,
    interfaces: site.telemetry.interfaces.map((i) => {
      const got = r.rates?.get(i.name);
      const link = r.links.get(i.name);
      const speed = link?.speedMbps && link.speedMbps > 0 ? link.speedMbps : i.linkSpeedMbps;
      const rxMbps = got?.rx ?? i.rxMbps;
      const txMbps = got?.tx ?? i.txMbps;
      // Porta que nunca recebeu tráfego está sem uso; avisar que "caiu" seria alarme falso
      const linkStatus = link?.up === undefined || i.rxBytes === 0 ? i.linkStatus : link.up ? 'up' : 'down';
      return {
        ...i,
        rxMbps,
        txMbps,
        linkStatus,
        linkSpeedMbps: speed,
        // Link full-duplex: cada sentido tem a velocidade inteira
        utilizationPercent: speed > 0 ? Math.min(100, round((Math.max(rxMbps, txMbps) / speed) * 100, 1)) : 0,
      };
    }),
  };
}

export function sampleFromReading(site: FirewallSiteRecord, r: LiveReading): MetricSample {
  const wan = site.telemetry.interfaces.filter((i) => i.role !== 'internal').map((i) => i.name);
  const sum = (dir: 'rx' | 'tx') =>
    r.rates === null || wan.length === 0 ? null : round(wan.reduce((s, n) => s + (r.rates!.get(n)?.[dir] ?? 0), 0));
  const ifaces: Record<string, [number, number]> = {};
  for (const [name, v] of r.rates ?? []) if (v.rx > 0 || v.tx > 0) ifaces[name] = [v.rx, v.tx];
  return {
    ts: new Date(r.atMs).toISOString(),
    cpuPercent: r.cpuPercent,
    memoryPercent: r.memoryPercent,
    activeConnections: r.activeConnections,
    wanRxMbps: sum('rx'),
    wanTxMbps: sum('tx'),
    ...(r.rates ? { ifaces } : {}),
  };
}

/** Tamanho do ponto no gráfico para cada período, em segundos. */
export function metricBucketSeconds(hours: number): number {
  if (hours <= 6) return 60;
  if (hours <= 24) return 300;
  if (hours <= 168) return 1800;
  return 7200;
}

/** Mesma conta do banco (`loadMetricSeries`), para quando os dados ficam em arquivo. */
export function bucketMetrics(samples: MetricSample[], bucketSec: number, iface: string | null): MetricPoint[] {
  const groups = new Map<number, MetricSample[]>();
  for (const s of samples) {
    const t = Math.floor(Date.parse(s.ts) / 1000 / bucketSec) * bucketSec * 1000;
    if (!Number.isFinite(t)) continue;
    const g = groups.get(t);
    if (g) g.push(s);
    else groups.set(t, [s]);
  }
  const band = (s: MetricSample, i: 0 | 1): number | null => {
    if (iface) return s.ifaces ? (s.ifaces[iface]?.[i] ?? 0) : null;
    // Amostras antigas gravavam 0/0 quando não havia leitura anterior para comparar
    if (!s.ifaces && !s.wanRxMbps && !s.wanTxMbps) return null;
    return i === 0 ? s.wanRxMbps : s.wanTxMbps;
  };
  const max = (v: Array<number | null>) => {
    const ok = v.filter((x): x is number => x !== null);
    return ok.length ? Math.max(...ok) : null;
  };
  return [...groups.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([t, g]) => ({
      ts: new Date(t).toISOString(),
      cpuPercent: averageOf(g.map((s) => s.cpuPercent)),
      memoryPercent: averageOf(g.map((s) => s.memoryPercent)),
      activeConnections: averageOf(g.map((s) => s.activeConnections)),
      rxMbps: averageOf(g.map((s) => band(s, 0))),
      txMbps: averageOf(g.map((s) => band(s, 1))),
      rxPeakMbps: max(g.map((s) => band(s, 0))),
      txPeakMbps: max(g.map((s) => band(s, 1))),
      cpuPeakPercent: max(g.map((s) => s.cpuPercent)),
      memoryPeakPercent: max(g.map((s) => s.memoryPercent)),
      connectionsPeak: max(g.map((s) => s.activeConnections)),
    }));
}

export interface InterfaceBucket {
  t: number;
  name: string;
  rx: number;
  tx: number;
  rxPeak: number;
  txPeak: number;
}

/** Intervalo do resumo por interface: perto de 60 pontos, e nunca menor que o ritmo de coleta. */
export const usageBucketSeconds = (hours: number): number => Math.max(300, hours * 60);

/** Mesma conta do banco (`loadInterfaceBuckets`): interface ausente numa amostra conta como zero. */
export function bucketInterfaces(samples: MetricSample[], bucketSec: number): InterfaceBucket[] {
  const groups = new Map<number, MetricSample[]>();
  for (const s of samples) {
    if (!s.ifaces) continue;
    const t = Math.floor(Date.parse(s.ts) / 1000 / bucketSec) * bucketSec * 1000;
    const g = groups.get(t);
    if (g) g.push(s);
    else groups.set(t, [s]);
  }
  return [...groups.entries()]
    .sort((a, b) => a[0] - b[0])
    .flatMap(([t, g]) =>
      [...new Set(g.flatMap((s) => Object.keys(s.ifaces ?? {})))].sort().map((name) => {
        const rx = g.map((s) => s.ifaces?.[name]?.[0] ?? 0);
        const tx = g.map((s) => s.ifaces?.[name]?.[1] ?? 0);
        const sum = (v: number[]) => v.reduce((a, b) => a + b, 0);
        return { t, name, rx: sum(rx) / g.length, tx: sum(tx) / g.length, rxPeak: Math.max(...rx), txPeak: Math.max(...tx) };
      })
    );
}

/** Junta os intervalos em um resumo por interface, da que mais consumiu para a que menos consumiu. */
export function summarizeInterfaces(rows: InterfaceBucket[], times: number[], bucketSec: number): InterfaceUsage[] {
  const byName = new Map<string, Map<number, InterfaceBucket>>();
  for (const r of rows) {
    const m = byName.get(r.name);
    if (m) m.set(r.t, r);
    else byName.set(r.name, new Map([[r.t, r]]));
  }
  const n = Math.max(1, times.length);
  return [...byName.entries()]
    .map(([name, m]) => {
      const list = [...m.values()];
      const rx = list.reduce((s, r) => s + r.rx, 0);
      const tx = list.reduce((s, r) => s + r.tx, 0);
      return {
        name,
        rxAvgMbps: round(rx / n),
        txAvgMbps: round(tx / n),
        rxPeakMbps: round(Math.max(...list.map((r) => r.rxPeak))),
        txPeakMbps: round(Math.max(...list.map((r) => r.txPeak))),
        rxBytes: Math.round((rx * bucketSec * 1e6) / 8),
        txBytes: Math.round((tx * bucketSec * 1e6) / 8),
        points: times.map((t): [number, number] => [t, round((m.get(t)?.rx ?? 0) + (m.get(t)?.tx ?? 0))]),
      };
    })
    .sort((a, b) => b.rxBytes + b.txBytes - (a.rxBytes + a.txBytes));
}
