import type { InterfaceTelemetry, InterfaceUsage, LiveTelemetryStatus, MetricPoint } from './types.ts';

export interface ResourceHistory {
  /** Resumo do firewall inteiro por período. */
  periods: Array<{ label: string; samples: MetricPoint[] }>;
  /** Amostras das últimas 24 h, para o detalhe por hora. */
  day: MetricPoint[];
  /** Consumo por interface por período. */
  usage: Array<{ label: string; list: InterfaceUsage[] }>;
}

const HOUR_MS = 3_600_000;
const MAX_INTERFACES = 30;

const when = (ms: number) => new Date(ms).toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
const one = (v: number) => String(Number(v.toFixed(1)));

type NumKey = Exclude<keyof MetricPoint, 'ts'>;
const METRICS: Array<{ label: string; unit: string; avg: NumKey; peak: NumKey }> = [
  { label: 'CPU', unit: '%', avg: 'cpuPercent', peak: 'cpuPeakPercent' },
  { label: 'Memória', unit: '%', avg: 'memoryPercent', peak: 'memoryPeakPercent' },
  { label: 'Conexões ativas', unit: '', avg: 'activeConnections', peak: 'connectionsPeak' },
  { label: 'WAN entrada', unit: ' Mbps', avg: 'rxMbps', peak: 'rxPeakMbps' },
  { label: 'WAN saída', unit: ' Mbps', avg: 'txMbps', peak: 'txPeakMbps' },
];

function stat(samples: MetricPoint[], avgKey: NumKey, peakKey: NumKey): { avg: number; peak: number; at: number } | null {
  let sum = 0;
  let count = 0;
  let peak = -1;
  let at = 0;
  for (const s of samples) {
    const a = s[avgKey];
    if (a === null) continue;
    sum += a;
    count += 1;
    const p = s[peakKey] ?? a;
    if (p > peak) {
      peak = p;
      at = Date.parse(s.ts);
    }
  }
  return count ? { avg: sum / count, peak, at } : null;
}

function hourly(samples: MetricPoint[]): string[] {
  const byHour = new Map<number, MetricPoint[]>();
  for (const s of samples) {
    const h = Math.floor(Date.parse(s.ts) / HOUR_MS) * HOUR_MS;
    const g = byHour.get(h);
    if (g) g.push(s);
    else byHour.set(h, [s]);
  }
  return [...byHour.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([h, g]) => {
      const parts = METRICS.flatMap((m) => {
        const s = stat(g, m.avg, m.peak);
        return s ? [`${m.label} ${one(s.avg)}/${one(s.peak)}${m.unit}`] : [];
      });
      return `- ${when(h)}: ${parts.join(' | ') || 'sem leitura'}`;
    });
}

/** Texto do consumo de banda e dos recursos do firewall para a IA. Diz o que falta, para ela não supor. */
export function buildResourceContext(live: LiveTelemetryStatus, interfaces: InterfaceTelemetry[], history: ResourceHistory | null): string {
  const tz = new Date().toLocaleTimeString('pt-BR', { timeZoneName: 'longOffset' }).split(' ').pop() ?? '';
  const lines = [`Consumo de banda e recursos do firewall (horários locais, ${tz}; os syslogs abaixo estão em UTC):`];

  if (live.at) {
    const now = [
      live.cpuPercent !== null ? `CPU ${one(live.cpuPercent)}%` : '',
      live.memoryPercent !== null ? `Memória ${one(live.memoryPercent)}%` : '',
      live.activeConnections !== null ? `Conexões ${live.activeConnections}` : '',
      live.rxMbps !== null ? `WAN entrada ${one(live.rxMbps)} Mbps` : '',
      live.txMbps !== null ? `WAN saída ${one(live.txMbps)} Mbps` : '',
    ].filter(Boolean);
    lines.push(`Leitura atual (${live.source === 'snmp' ? 'SNMP' : 'API'}, ${when(Date.parse(live.at))}): ${now.join(' | ') || 'sem valores'}`);
  }
  if (live.snmpError) lines.push(`Aviso: a última leitura por SNMP falhou (${live.snmpError}).`);

  if (!history) {
    lines.push('O histórico de consumo não pôde ser lido agora; não conclua nada sobre períodos anteriores.');
    return lines.join('\n');
  }

  for (const p of history.periods) {
    const first = p.samples[0];
    if (!first) {
      lines.push(`${p.label}: sem leituras gravadas.`);
      continue;
    }
    lines.push(`${p.label} (leituras desde ${when(Date.parse(first.ts))}):`);
    for (const m of METRICS) {
      const s = stat(p.samples, m.avg, m.peak);
      if (s) lines.push(`- ${m.label}: média ${one(s.avg)}${m.unit}, pico ${one(s.peak)}${m.unit} em ${when(s.at)}`);
    }
  }
  const measured = [history.day, ...history.periods.map((p) => p.samples)].flat();
  const missing = METRICS.filter((m) => !measured.some((s) => s[m.avg] !== null)).map((m) => m.label);
  if (missing.length > 0) {
    lines.push(`Sem leitura de: ${missing.join(', ')}.${live.snmpEnabled ? '' : ' A leitura por SNMP não está ativa neste firewall.'}`);
  }
  if (history.day.length > 0) lines.push('Últimas 24 h, hora a hora (média/pico):', ...hourly(history.day));

  const byName = new Map(interfaces.map((i) => [i.name, i]));
  for (const u of history.usage) {
    if (u.list.length === 0) continue;
    lines.push(`Consumo por interface, ${u.label} (média/pico em Mbps, da que mais consumiu para a que menos consumiu):`);
    for (const x of u.list.slice(0, MAX_INTERFACES)) {
      const i = byName.get(x.name);
      const speed = i?.linkSpeedMbps ?? 0;
      const use = speed > 0 ? ` | pico = ${one((Math.max(x.rxPeakMbps, x.txPeakMbps) / speed) * 100)}% do link de ${speed} Mbps` : '';
      lines.push(
        `- ${x.name}${i ? ` (${i.zone}${i.ip && i.ip !== '-' && !i.ip.startsWith('0.0.0.0') ? `, ${i.ip}` : ''})` : ''}: entrada ${one(x.rxAvgMbps)}/${one(x.rxPeakMbps)} | saída ${one(x.txAvgMbps)}/${one(x.txPeakMbps)} | volume estimado ${one((x.rxBytes + x.txBytes) / 1e9)} GB${use}`
      );
    }
    if (u.list.length > MAX_INTERFACES) lines.push(`- (mais ${u.list.length - MAX_INTERFACES} interfaces com consumo menor)`);
  }
  return lines.join('\n');
}
