import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowDown, ArrowUp, Download, FileText, Loader2 } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { ReportBranding } from '../../shared/branding.ts';
import type { AuditOverview, FirewallVendor, InterfaceUsage, LiveTelemetryStatus, MetricPoint } from '../types.ts';
import { fillTimeline, type TimelineRow } from '../utils/metricTimeline.ts';
import { downloadCsv } from '../utils/csv.ts';
import type { ResourcesReport } from '../utils/exportResourcesPdf.ts';
import { describeInterface, interfaceIp } from '../utils/interfaceFilter.ts';
import { axisTicks, fmtBytes, fmtMbps, formatDateTime, formatTick, RANGES } from '../utils/resourceFormat.ts';
import { vendorApiUrl } from '../utils/vendorApi.ts';
import { AXIS_TICK, ChartTip, ChipLegend, GRAD, nfBr, SeriesDefs, strokeFor, type TipRow } from './chartKit.tsx';
import { DeviceHealthCard } from './DeviceHealthCard.tsx';
import { InterfaceFilter } from './InterfaceFilter.tsx';

interface Props {
  vendor: FirewallVendor;
  overview: AuditOverview;
  readOnly: boolean;
  onGoToConnect: () => void;
}

interface Series {
  hours: number;
  iface: string;
  bucketSeconds: number;
  toMs: number;
  samples: MetricPoint[];
}

const fmtPct = (v: number) => `${v.toFixed(0)}%`;
const fmtInt = (v: number) => nfBr(Math.round(v));
const opt = (v: number | null | undefined, fmt: (n: number) => string) => (v === null || v === undefined ? '—' : fmt(v));
/** Rótulo curto do eixo: cabe numa linha só. */
const fmtAxisBand = (v: number) => (v >= 1000 ? `${nfBr(Number((v / 1000).toFixed(1)))} G` : `${nfBr(Number(v.toFixed(v < 10 ? 1 : 0)))} M`);
const fmtAxisInt = (v: number) => (v >= 1000 ? `${nfBr(Number((v / 1000).toFixed(1)))} mil` : String(v));

function stats(samples: MetricPoint[], avgKey: keyof MetricPoint, peakKey: keyof MetricPoint) {
  const nums = (k: keyof MetricPoint) => samples.map((s) => s[k]).filter((v): v is number => typeof v === 'number');
  const a = nums(avgKey);
  const p = nums(peakKey);
  return {
    avg: a.length ? a.reduce((x, y) => x + y, 0) / a.length : null,
    peak: p.length ? Math.max(...p) : null,
  };
}

interface ChartSeries {
  key: 'cpu' | 'mem' | 'conn' | 'rx' | 'tx';
  name: string;
  grad: keyof typeof GRAD;
}

function TimeChart({ id, data, hours, toMs, series, fmt, yFmt, yMax }: {
  id: string;
  data: TimelineRow[];
  hours: number;
  toMs: number;
  series: ChartSeries[];
  fmt: (v: number) => string;
  yFmt?: (v: number) => string;
  yMax?: number;
}) {
  const from = toMs - hours * 3_600_000;
  return (
    <div className="h-52">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 8, left: -4, bottom: 0 }}>
          <SeriesDefs id={id} series={series.map((s) => ({ key: s.grad, fill: true }))} />
          <CartesianGrid strokeDasharray="2 6" stroke="var(--fw-border)" vertical={false} />
          <XAxis dataKey="t" type="number" scale="time" domain={[from, toMs]} ticks={axisTicks(from, toMs, hours)} allowDataOverflow tickFormatter={(v: number) => formatTick(v, hours)} tick={AXIS_TICK} tickLine={false} axisLine={false} minTickGap={24} />
          <YAxis domain={[0, yMax ?? 'auto']} tick={AXIS_TICK} tickLine={false} axisLine={false} width={56} tickFormatter={yFmt ?? fmt} />
          <Tooltip cursor={{ stroke: 'var(--fw-border-strong)', strokeDasharray: '3 4' }} content={(p) => (
            <ChartTip active={p.active} payload={p.payload as unknown as TipRow[]} title={(r) => formatDateTime(new Date(Number(r.t)).toISOString())}
              rows={Object.fromEntries(series.map((s) => [s.key, { name: s.name, color: GRAD[s.grad][0], fmt }]))} />
          )} />
          {series.map((s) => (
            <Area key={s.key} type="monotone" dataKey={s.key} name={s.name} stroke={strokeFor(`${s.grad}-s-${id}`, data.map((d) => d[s.key]), GRAD[s.grad][0])} fill={`url(#${s.grad}-f-${id})`} fillOpacity={0.6} dot={false} strokeWidth={2} isAnimationActive={false} />
          ))}
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

/** Cores distintas entre si para comparar interfaces; a cor acompanha a interface, não a posição. */
const LINE_COLORS = ['#3b82f6', '#f97316', '#14b8a6', '#a855f7', '#e11d48', '#84a318', '#0ea5e9', '#b45309'];

/** Uma linha por interface, com a soma de entrada e saída. */
function CompareChart({ items, colors, hours, toMs, bucketSeconds }: {
  items: InterfaceUsage[];
  colors: Map<string, string>;
  hours: number;
  toMs: number;
  bucketSeconds: number;
}) {
  const from = toMs - hours * 3_600_000;
  const rows: Array<Record<string, number | null>> = [];
  (items[0]?.points ?? []).forEach(([t], n) => {
    const prev = rows[rows.length - 1];
    // Vazio onde a coleta parou, para a linha não ligar dois momentos distantes
    if (prev && t - Number(prev.t) > bucketSeconds * 2500) {
      rows.push({ t: Number(prev.t) + 1000, ...Object.fromEntries(items.map((_, i) => [`s${i}`, null])) });
    }
    rows.push({ t, ...Object.fromEntries(items.map((u, i) => [`s${i}`, u.points[n]?.[1] ?? null])) });
  });
  const color = (u: InterfaceUsage) => colors.get(u.name) ?? LINE_COLORS[0];
  return (
    <div className="h-60">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={rows} margin={{ top: 8, right: 8, left: -4, bottom: 0 }}>
          <CartesianGrid strokeDasharray="2 6" stroke="var(--fw-border)" vertical={false} />
          <XAxis dataKey="t" type="number" scale="time" domain={[from, toMs]} ticks={axisTicks(from, toMs, hours)} allowDataOverflow tickFormatter={(v: number) => formatTick(v, hours)} tick={AXIS_TICK} tickLine={false} axisLine={false} minTickGap={24} />
          <YAxis domain={[0, 'auto']} tick={AXIS_TICK} tickLine={false} axisLine={false} width={56} tickFormatter={fmtAxisBand} />
          <Tooltip cursor={{ stroke: 'var(--fw-border-strong)', strokeDasharray: '3 4' }} content={(p) => (
            <ChartTip active={p.active} payload={p.payload as unknown as TipRow[]} title={(r) => formatDateTime(new Date(Number(r.t)).toISOString())}
              rows={Object.fromEntries(items.map((u, i) => [`s${i}`, { name: u.name, color: color(u), fmt: fmtMbps }]))} />
          )} />
          {items.map((u, i) => (
            <Line key={u.name} type="monotone" dataKey={`s${i}`} name={u.name} stroke={color(u)} dot={false} strokeWidth={2} isAnimationActive={false} />
          ))}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

const byNatural = (a: string, b: string) => a.localeCompare(b, 'pt-BR', { numeric: true });

function readFilter(key: string): string[] {
  try {
    const v: unknown = JSON.parse(localStorage.getItem(key) ?? '[]');
    return Array.isArray(v) ? v.map(String) : [];
  } catch {
    return [];
  }
}

function Sparkline({ points }: { points: Array<[number, number]> }) {
  if (points.length < 2) return <span className="text-xs text-[var(--fw-text-subtle)]">—</span>;
  const max = Math.max(...points.map((p) => p[1]), 0.01);
  const t0 = points[0][0];
  const span = points[points.length - 1][0] - t0 || 1;
  const line = points.map(([t, v]) => `${(((t - t0) / span) * 120).toFixed(1)},${(26 - (v / max) * 23).toFixed(1)}`).join(' ');
  return (
    <svg viewBox="0 0 120 28" width="120" height="28" aria-hidden="true" preserveAspectRatio="none">
      <polygon points={`0,28 ${line} 120,28`} fill="var(--fw-accent-mid)" opacity="0.18" />
      <polyline points={line} fill="none" stroke="var(--fw-accent-mid)" strokeWidth="1.5" strokeLinejoin="round" />
    </svg>
  );
}

const exportBtn =
  'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border text-sm font-medium bg-white text-[var(--fw-text-body)] border-[var(--fw-border-strong)] hover:bg-[var(--fw-surface-alt)] disabled:opacity-50 disabled:cursor-not-allowed';
const card = 'bg-white border border-[var(--fw-border)] rounded-lg';

/** Consumo de banda por interface e uso de CPU, memória e conexões, do momento até 30 dias. */
export function ResourcesView({ vendor, overview, readOnly, onGoToConnect }: Props) {
  const [hours, setHours] = useState(24);
  const filterKey = `fwaudit:iface-filter:${vendor}:${overview.activeSite.id}`;
  const [filter, setFilter] = useState<string[]>(() => readFilter(filterKey));
  /** Interface aberta em detalhe; sem ela o gráfico mostra o filtro ou, sem filtro, as WAN. */
  const [focus, setFocus] = useState('');
  const iface = focus || (filter.length === 1 ? filter[0] : '');
  const [resources, setResources] = useState<Series | null>(null);
  const [band, setBand] = useState<Series | null>(null);
  const [usage, setUsage] = useState<{ hours: number; toMs: number; bucketSeconds: number; list: InterfaceUsage[] } | null>(null);
  const [live, setLive] = useState<LiveTelemetryStatus | null>(null);
  const [failed, setFailed] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportFailed, setExportFailed] = useState(false);
  const chartRef = useRef<HTMLElement>(null);
  const pick = (name: string) => {
    setFocus(name);
    const box = chartRef.current?.getBoundingClientRect();
    if (name && box && box.top < 0) {
      const calm = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      chartRef.current?.scrollIntoView({ behavior: calm ? 'auto' : 'smooth', block: 'start' });
    }
  };

  useEffect(() => {
    let cancelled = false;
    const get = async <T,>(path: string): Promise<T> => {
      const res = await fetch(vendorApiUrl(vendor, path));
      if (!res.ok) throw new Error(String(res.status));
      return (await res.json()) as T;
    };
    const load = async () => {
      type MetricsReply = { bucketSeconds: number; samples: MetricPoint[]; live: LiveTelemetryStatus | null };
      try {
        const [all, one, ifs] = await Promise.all([
          get<MetricsReply>(`/metrics?hours=${hours}`),
          iface ? get<MetricsReply>(`/metrics?hours=${hours}&iface=${encodeURIComponent(iface)}`) : null,
          get<{ bucketSeconds: number; interfaces: InterfaceUsage[] }>(`/metrics/interfaces?hours=${hours}`),
        ]);
        if (cancelled) return;
        const pack = (r: MetricsReply, name: string): Series => ({ hours, iface: name, bucketSeconds: r.bucketSeconds, toMs: Date.now(), samples: r.samples ?? [] });
        setResources(pack(all, ''));
        setBand(pack(one ?? all, iface));
        setUsage({ hours, toMs: Date.now(), bucketSeconds: ifs.bucketSeconds, list: ifs.interfaces ?? [] });
        setLive(all.live ?? null);
        setFailed(false);
      } catch {
        if (!cancelled) setFailed(true);
      }
    };
    void load();
    // Períodos longos mudam devagar e custam mais ao banco
    const timer = setInterval(() => void load(), hours <= 24 ? 60_000 : 5 * 60_000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [vendor, hours, iface]);

  const resRows = useMemo(() => (resources ? fillTimeline(resources.samples, resources.bucketSeconds) : []), [resources]);
  const bandRows = useMemo(() => (band ? fillTimeline(band.samples, band.bucketSeconds) : []), [band]);

  const appliance = overview.appliance;
  const interfaces = overview.telemetry?.interfaces ?? [];
  const byName = new Map(interfaces.map((i) => [i.name, i]));
  const samples = resources?.samples ?? [];
  const cpu = stats(samples, 'cpuPercent', 'cpuPeakPercent');
  const mem = stats(samples, 'memoryPercent', 'memoryPeakPercent');
  const conn = stats(samples, 'activeConnections', 'connectionsPeak');
  const wanIn = stats(samples, 'rxMbps', 'rxPeakMbps');
  const wanOut = stats(samples, 'txMbps', 'txPeakMbps');
  const wan = interfaces.filter((i) => i.role !== 'internal');
  const hasLoad = resRows.some((r) => r.cpu !== null || r.mem !== null);
  const hasConn = resRows.some((r) => r.conn !== null);
  const hasBand = bandRows.some((r) => r.rx !== null);

  const allUsage = usage?.list ?? [];
  const list = filter.length > 0 ? allUsage.filter((u) => filter.includes(u.name)) : allUsage;
  const ipOf = (name: string) => interfaceIp(byName.get(name)?.ip);
  const describe = (name: string) => describeInterface(name, byName.get(name)?.zone, ipOf(name));
  const options = [...new Set([...interfaces.map((i) => i.name), ...allUsage.map((u) => u.name), ...filter])]
    .sort(byNatural)
    .map((name) => ({ name, zone: byName.get(name)?.zone ?? '-', ip: ipOf(name) }));
  const changeFilter = (names: string[]) => {
    const next = [...new Set(names)].sort(byNatural);
    setFilter(next);
    setFocus('');
    try {
      localStorage.setItem(filterKey, JSON.stringify(next));
    } catch {
      /* sem armazenamento: só não lembra a escolha */
    }
  };
  const colors = new Map(filter.map((name, i) => [name, LINE_COLORS[i % LINE_COLORS.length]]));
  const comparing = !focus && filter.length > 1;
  // A lista já vem por consumo: além de oito linhas o gráfico fica ilegível
  const compared = list.slice(0, LINE_COLORS.length).sort((a, b) => byNatural(a.name, b.name));
  const sumOf = (k: 'rxAvgMbps' | 'txAvgMbps' | 'rxBytes' | 'txBytes') => list.reduce((s, u) => s + u[k], 0);
  const sumNow = (k: 'rxMbps' | 'txMbps') => list.reduce((s, u) => s + (byName.get(u.name)?.[k] ?? 0), 0);
  const idle = options.map((o) => o.name).filter((n) => !allUsage.some((u) => u.name === n) && (filter.length === 0 || filter.includes(n)));
  const pair = (rx: string, tx: string) => (
    <>
      <span className="block whitespace-nowrap"><ArrowDown className="inline w-3 h-3 mr-1 text-teal-600" aria-label="entrada" />{rx}</span>
      <span className="block whitespace-nowrap"><ArrowUp className="inline w-3 h-3 mr-1 text-violet-600" aria-label="saída" />{tx}</span>
    </>
  );
  const topBytes = list.reduce((m, u) => Math.max(m, u.rxBytes + u.txBytes), 0) || 1;
  const rangeLabel = RANGES.find((r) => r.hours === hours)?.label ?? `${hours} h`;
  const firstMs = samples[0] ? Date.parse(samples[0].ts) : null;
  const startsLate = firstMs !== null && resources !== null && firstMs - (resources.toMs - resources.hours * 3_600_000) > Math.max(resources.hours * 360_000, 900_000);

  const tiles: Array<{ label: string; now: string; avg: string; peak: string }> = [
    { label: 'CPU', now: opt(live?.cpuPercent ?? appliance.cpuPercent, fmtPct), avg: opt(cpu.avg, fmtPct), peak: opt(cpu.peak, fmtPct) },
    { label: 'Memória', now: opt(live?.memoryPercent ?? appliance.memoryPercent, fmtPct), avg: opt(mem.avg, fmtPct), peak: opt(mem.peak, fmtPct) },
    { label: 'Conexões ativas', now: opt(live?.activeConnections ?? appliance.activeConnections, fmtInt), avg: opt(conn.avg, fmtInt), peak: opt(conn.peak, fmtInt) },
    { label: 'WAN, entrada', now: opt(live?.rxMbps ?? (wan.length ? wan.reduce((s, i) => s + i.rxMbps, 0) : null), fmtMbps), avg: opt(wanIn.avg, fmtMbps), peak: opt(wanIn.peak, fmtMbps) },
    { label: 'WAN, saída', now: opt(live?.txMbps ?? (wan.length ? wan.reduce((s, i) => s + i.txMbps, 0) : null), fmtMbps), avg: opt(wanOut.avg, fmtMbps), peak: opt(wanOut.peak, fmtMbps) },
  ];

  // Só exporta quando a tela já mostra o período escolhido, para o arquivo não sair com dados do anterior
  const canExport = usage !== null && resources !== null && usage.hours === hours && resources.hours === hours;
  const fileBase = `consumo-${vendor}-${rangeLabel.replace(/\s/g, '')}-${new Date().toLocaleDateString('sv-SE')}`;

  const exportPdf = async () => {
    if (!usage || !resources) return;
    setExporting(true);
    setExportFailed(false);
    try {
      const get = async <T,>(path: string): Promise<T> => {
        const res = await fetch(vendorApiUrl(vendor, path));
        if (!res.ok) throw new Error(String(res.status));
        return (await res.json()) as T;
      };
      // Sem a identidade do cliente o relatório ainda vale: sai com o cabeçalho padrão
      const branding = await get<ReportBranding>('/branding').catch(() => null);
      const details: ResourcesReport['details'] = [];
      // Uma por vez: o banco do servidor é lento
      if (filter.length > 0) {
        for (const u of compared) {
          const m = await get<{ samples: MetricPoint[]; bucketSeconds: number }>(`/metrics?hours=${hours}&iface=${encodeURIComponent(u.name)}`);
          details.push({ name: u.name, samples: m.samples, bucketSeconds: m.bucketSeconds });
        }
      }
      const { exportResourcesPdf } = await import('../utils/exportResourcesPdf.ts');
      await exportResourcesPdf(
        {
          vendor,
          siteName: overview.activeSite.name,
          model: appliance.model,
          hours,
          toMs: usage.toMs,
          samples: resources.samples,
          bucketSeconds: resources.bucketSeconds,
          usageBucketSeconds: usage.bucketSeconds,
          filter,
          interfaces: list.map((u) => ({ ...u, zone: byName.get(u.name)?.zone ?? '-', ip: ipOf(u.name) })),
          charted: compared.map((u) => u.name),
          idle: idle.map((n) => describeInterface(n, undefined, ipOf(n))),
          details,
          snmpMissing: vendor === 'sonicwall' && !live?.snmpEnabled,
        },
        branding,
        `${fileBase}.pdf`
      );
    } catch {
      setExportFailed(true);
    } finally {
      setExporting(false);
    }
  };

  const exportCsv = () =>
    downloadCsv(
      `${fileBase}.csv`,
      ['Interface', 'IP', 'Zona', 'Entrada média (Mbps)', 'Saída média (Mbps)', 'Entrada pico (Mbps)', 'Saída pico (Mbps)', 'Entrada (bytes)', 'Saída (bytes)', 'Total (bytes)'],
      list.map((u) => [u.name, ipOf(u.name), byName.get(u.name)?.zone ?? '', u.rxAvgMbps, u.txAvgMbps, u.rxPeakMbps, u.txPeakMbps, u.rxBytes, u.txBytes, u.rxBytes + u.txBytes])
    );

  const noLoadText =
    vendor === 'sonicwall' && !live?.snmpEnabled
      ? 'Este SonicWall não informa estes dados pela API. É preciso ativar o SNMP.'
      : 'Nenhuma leitura neste período.';
  const empty = (text: string, action = false) => (
    <div className="h-52 flex flex-col items-center justify-center gap-2 text-center text-sm text-[var(--fw-text-muted)] px-6">
      <p>{text}</p>
      {action && !readOnly && vendor === 'sonicwall' && !live?.snmpEnabled && (
        <button type="button" onClick={onGoToConnect} className="font-medium text-[var(--fw-accent)] hover:underline">
          Configurar SNMP
        </button>
      )}
    </div>
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-[var(--fw-heading)]">Consumo e recursos</h2>
          <p className="text-sm text-[var(--fw-text-muted)] mt-0.5">
            {startsLate && firstMs !== null
              ? `Há histórico gravado a partir de ${formatDateTime(new Date(firstMs).toISOString())}. O sistema guarda um mês.`
              : 'O sistema guarda um mês de histórico.'}
          </p>
        </div>
        <div className="flex flex-wrap gap-x-4 gap-y-2">
        <div className="flex gap-1.5" role="group" aria-label="Período">
          {RANGES.map((r) => (
            <button
              key={r.hours}
              type="button"
              aria-pressed={hours === r.hours}
              onClick={() => setHours(r.hours)}
              className={`px-3 py-1.5 rounded-md border text-sm font-medium ${
                hours === r.hours
                  ? 'bg-[var(--fw-accent)] text-white border-[var(--fw-accent)]'
                  : 'bg-white text-[var(--fw-text-body)] border-[var(--fw-border-strong)] hover:bg-[var(--fw-surface-alt)]'
              }`}
            >
              {r.label}
            </button>
          ))}
        </div>
        <div className="flex gap-1.5" role="group" aria-label="Relatório">
          <button type="button" onClick={() => void exportPdf()} disabled={!canExport || exporting} className={exportBtn}>
            {exporting ? <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" /> : <FileText className="w-4 h-4" aria-hidden="true" />}
            {exporting ? 'Gerando…' : 'Relatório PDF'}
          </button>
          <button type="button" onClick={exportCsv} disabled={!canExport || list.length === 0} className={exportBtn}>
            <Download className="w-4 h-4" aria-hidden="true" /> CSV
          </button>
        </div>
        </div>
      </div>

      {exportFailed && (
        <p role="alert" className="px-4 py-3 text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg">
          Não foi possível gerar o relatório. Tente de novo.
        </p>
      )}

      {failed && (
        <p role="alert" className="px-4 py-3 text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg">
          Não foi possível atualizar os dados. Uma nova tentativa será feita em instantes.
        </p>
      )}

      <dl className={`${card} grid grid-cols-2 md:grid-cols-3 xl:grid-cols-5`}>
        {tiles.map((t) => (
          <div key={t.label} className="px-4 py-3">
            <dt className="text-xs text-[var(--fw-text-muted)]">{t.label}</dt>
            <dd className="text-xl font-semibold text-[var(--fw-heading)] tabular-nums mt-0.5">{t.now}</dd>
            <dd className="text-xs text-[var(--fw-text-muted)] tabular-nums mt-0.5">
              média {t.avg} · pico {t.peak}
            </dd>
          </div>
        ))}
      </dl>

      {resources === null ? (
        !failed && (
          <p className="flex items-center gap-2 text-sm text-[var(--fw-text-muted)]">
            <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" /> Carregando…
          </p>
        )
      ) : (
        <>
          <InterfaceFilter options={options} selected={filter} colors={colors} onChange={changeFilter} />

          <section ref={chartRef} className={`${card} p-4 scroll-mt-4`}>
            <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
              <h3 className="text-sm font-semibold text-[var(--fw-heading)]">
                Banda:{' '}
                {comparing
                  ? `${compared.map((u) => u.name).join(', ') || filter.join(', ')} (entrada + saída)`
                  : band?.iface
                    ? describe(band.iface)
                    : 'todas as WAN'}
              </h3>
              {focus && filter.length !== 1 && (
                <button type="button" onClick={() => setFocus('')} className="text-sm font-medium text-[var(--fw-accent)] hover:underline">
                  {filter.length > 1 ? `Comparar as ${filter.length} escolhidas` : 'Ver todas as WAN'}
                </button>
              )}
            </div>
            {comparing ? (
              compared.length > 0 && usage ? (
                <>
                  <ChipLegend items={compared.map((u) => ({ color: colors.get(u.name) ?? LINE_COLORS[0], label: ipOf(u.name) ? `${u.name} · ${ipOf(u.name)}` : u.name }))} />
                  <CompareChart items={compared} colors={colors} hours={usage.hours} toMs={usage.toMs} bucketSeconds={usage.bucketSeconds} />
                  {list.length > compared.length && (
                    <p className="text-xs text-[var(--fw-text-muted)] mt-1">O gráfico mostra as {compared.length} que mais consumiram; a tabela mostra todas as escolhidas.</p>
                  )}
                </>
              ) : (
                empty('Nenhuma leitura destas interfaces neste período.')
              )
            ) : (
              <>
                <ChipLegend items={[{ color: GRAD.teal[0], label: 'Entrada' }, { color: GRAD.violet[0], label: 'Saída' }]} />
                {hasBand && band ? (
                  <TimeChart id="res-band" data={bandRows} hours={band.hours} toMs={band.toMs} fmt={fmtMbps} yFmt={fmtAxisBand} series={[{ key: 'rx', name: 'Entrada', grad: 'teal' }, { key: 'tx', name: 'Saída', grad: 'violet' }]} />
                ) : (
                  empty('Nenhuma leitura de banda neste período.')
                )}
              </>
            )}
          </section>

          <section className={`${card} overflow-hidden`}>
            <div className="px-4 pt-4 pb-2">
              <h3 className="text-sm font-semibold text-[var(--fw-heading)]">Consumo por interface em {rangeLabel}</h3>
              <p className="text-xs text-[var(--fw-text-muted)] mt-0.5">Clique em uma interface para ver a entrada e a saída dela no gráfico acima.</p>
            </div>
            {list.length === 0 ? (
              <p className="px-4 pb-4 text-sm text-[var(--fw-text-muted)]">
                {!usage ? 'Carregando…' : filter.length > 0 ? 'As interfaces escolhidas não tiveram tráfego neste período.' : 'Ainda não há leitura por interface neste período.'}
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-left text-xs text-[var(--fw-text-muted)] border-b border-[var(--fw-border)]">
                      <th className="px-4 py-2 font-medium">Interface</th>
                      <th className="px-3 py-2 font-medium text-right">Agora</th>
                      <th className="px-3 py-2 font-medium text-right">Média</th>
                      <th className="px-3 py-2 font-medium text-right">Pico</th>
                      <th className="px-3 py-2 font-medium">Volume estimado</th>
                      <th className="px-4 py-2 font-medium">Tendência</th>
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((u) => {
                      const i = byName.get(u.name);
                      const total = u.rxBytes + u.txBytes;
                      const active = focus === u.name;
                      return (
                        <tr key={u.name} onClick={() => pick(active ? '' : u.name)} className={`cursor-pointer border-b last:border-b-0 border-[var(--fw-border)] ${active ? 'bg-[var(--fw-surface-alt)]' : 'hover:bg-[var(--fw-surface-alt)]'}`}>
                          <td className="px-4 py-2.5">
                            <button type="button" aria-pressed={active} className="font-medium text-[var(--fw-heading)] text-left">{u.name}</button>
                            {ipOf(u.name) && <span className="block text-xs font-mono text-[var(--fw-text-body)]">{ipOf(u.name)}</span>}
                            <span className="block text-xs text-[var(--fw-text-muted)]">
                              {i ? `${i.zone}${i.linkStatus === 'down' ? ' · link caído' : ''}` : 'não está mais no firewall'}
                            </span>
                          </td>
                          <td className="px-3 py-2.5 text-xs tabular-nums text-right">
                            {i ? pair(fmtMbps(i.rxMbps), fmtMbps(i.txMbps)) : '—'}
                          </td>
                          <td className="px-3 py-2.5 text-xs tabular-nums text-right">{pair(fmtMbps(u.rxAvgMbps), fmtMbps(u.txAvgMbps))}</td>
                          <td className="px-3 py-2.5 text-xs tabular-nums text-right">{pair(fmtMbps(u.rxPeakMbps), fmtMbps(u.txPeakMbps))}</td>
                          <td className="px-3 py-2.5 min-w-[150px]">
                            <span className="tabular-nums text-[var(--fw-heading)]">{fmtBytes(total)}</span>
                            <span className="block text-xs tabular-nums text-[var(--fw-text-muted)]">{fmtBytes(u.rxBytes)} entrada · {fmtBytes(u.txBytes)} saída</span>
                            <span className="block h-1 mt-1 rounded-full bg-[var(--fw-surface-alt)]">
                              <span className="block h-1 rounded-full bg-[var(--fw-accent-mid)]" style={{ width: `${Math.max(1, (total / topBytes) * 100)}%` }} />
                            </span>
                          </td>
                          <td className="px-4 py-2.5"><Sparkline points={u.points} /></td>
                        </tr>
                      );
                    })}
                  </tbody>
                  {filter.length > 1 && list.length > 1 && (
                    <tfoot>
                      <tr className="border-t border-[var(--fw-border-strong)]">
                        <th scope="row" className="px-4 py-2.5 text-left font-semibold text-[var(--fw-heading)]">Total do filtro</th>
                        <td className="px-3 py-2.5 text-xs tabular-nums text-right">{pair(fmtMbps(sumNow('rxMbps')), fmtMbps(sumNow('txMbps')))}</td>
                        <td className="px-3 py-2.5 text-xs tabular-nums text-right">{pair(fmtMbps(sumOf('rxAvgMbps')), fmtMbps(sumOf('txAvgMbps')))}</td>
                        {/* Picos acontecem em horários diferentes: somá-los daria um valor que nunca existiu */}
                        <td className="px-3 py-2.5 text-xs text-right text-[var(--fw-text-muted)]">—</td>
                        <td className="px-3 py-2.5">
                          <span className="tabular-nums font-medium text-[var(--fw-heading)]">{fmtBytes(sumOf('rxBytes') + sumOf('txBytes'))}</span>
                          <span className="block text-xs tabular-nums text-[var(--fw-text-muted)]">{fmtBytes(sumOf('rxBytes'))} entrada · {fmtBytes(sumOf('txBytes'))} saída</span>
                        </td>
                        <td />
                      </tr>
                    </tfoot>
                  )}
                </table>
              </div>
            )}
            {usage && idle.length > 0 && (
              <p className="px-4 py-3 border-t border-[var(--fw-border)] text-xs text-[var(--fw-text-muted)]">
                Sem tráfego no período: {idle.map((n) => describeInterface(n, undefined, ipOf(n))).join(', ')}.
              </p>
            )}
          </section>

          <div className="grid gap-4 xl:grid-cols-2">
            <section className={`${card} p-4`}>
              <h3 className="text-sm font-semibold text-[var(--fw-heading)] mb-2">CPU e memória</h3>
              {hasLoad ? (
                <>
                  <ChipLegend items={[{ color: GRAD.p95[0], label: 'CPU' }, { color: GRAD.requests[0], label: 'Memória' }]} />
                  <TimeChart id="res-load" data={resRows} hours={resources.hours} toMs={resources.toMs} fmt={fmtPct} yMax={100} series={[{ key: 'cpu', name: 'CPU', grad: 'p95' }, { key: 'mem', name: 'Memória', grad: 'requests' }]} />
                </>
              ) : (
                empty(noLoadText, true)
              )}
            </section>
            <section className={`${card} p-4`}>
              <h3 className="text-sm font-semibold text-[var(--fw-heading)] mb-2">Conexões ativas</h3>
              {hasConn ? (
                <>
                  <ChipLegend items={[{ color: GRAD.requests[0], label: 'Conexões' }]} />
                  <TimeChart id="res-conn" data={resRows} hours={resources.hours} toMs={resources.toMs} fmt={fmtInt} yFmt={fmtAxisInt} series={[{ key: 'conn', name: 'Conexões', grad: 'requests' }]} />
                </>
              ) : (
                empty(noLoadText, true)
              )}
            </section>
          </div>

          {overview.telemetry?.health && <DeviceHealthCard health={overview.telemetry.health} vpns={overview.telemetry.vpns} />}
        </>
      )}
    </div>
  );
}
