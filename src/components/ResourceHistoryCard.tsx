import { useEffect, useMemo, useState } from 'react';
import { Activity, AlertTriangle, CheckCircle2, GitCompareArrows } from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { AXIS_TICK, ChartTip, ChipLegend, GRAD, SeriesDefs, strokeFor, useIntroAnimation, type TipRow, ANIM_BAR_MS, ANIM_LINE_MS } from './chartKit.tsx';
import type { AuditOverview, FirewallVendor, LiveTelemetryStatus, MetricPoint } from '../types.ts';
import { fillTimeline } from '../utils/metricTimeline.ts';
import { vendorApiUrl } from '../utils/vendorApi.ts';

interface ResourceHistoryCardProps {
  vendor: FirewallVendor;
  overview: AuditOverview;
}

export const RANGES = [
  { hours: 1, label: '1 h' },
  { hours: 6, label: '6 h' },
  { hours: 24, label: '24 h' },
  { hours: 168, label: '7 d' },
  { hours: 720, label: '30 d' },
];

export function formatTick(ms: number, hours: number): string {
  const d = new Date(ms);
  if (hours > 168) return d.toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit' });
  return hours > 24
    ? `${d.toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit' })}h`
    : d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
}

/** Marcas do eixo distribuídas pelo período inteiro, em horários redondos. */
export function axisTicks(fromMs: number, toMs: number, hours: number): number[] {
  const stepMin = hours <= 1 ? 10 : hours <= 6 ? 60 : hours <= 24 ? 240 : hours <= 168 ? 1440 : 5760;
  const step = stepMin * 60_000;
  const offset = new Date(toMs).getTimezoneOffset() * 60_000;
  const ticks: number[] = [];
  for (let t = Math.ceil((fromMs - offset) / step) * step + offset; t <= toMs; t += step) ticks.push(t);
  return ticks;
}

export const fmtMbps = (v: number) => {
  const n = (x: number, d: number) => x.toLocaleString('pt-BR', { minimumFractionDigits: d, maximumFractionDigits: d });
  return v >= 1000 ? `${n(v / 1000, 2)} Gbps` : `${n(v, 1)} Mbps`;
};
const fmtPct = (v: number) => `${v.toFixed(0)}%`;
const shown = (v: number | null | undefined, fmt: (n: number) => string) => (v === null || v === undefined ? undefined : fmt(v));

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return 'nunca';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('pt-BR', {
    day: '2-digit',
    month: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

/**
 * Histórico da coleta contínua via API: CPU, memória e banda WAN ao longo do tempo, estado da
 * sincronização automática e últimas mudanças de configuração detectadas.
 */
export function ResourceHistoryCard({ vendor, overview }: ResourceHistoryCardProps) {
  const intro = useIntroAnimation();
  const [hours, setHours] = useState(24);
  const [iface, setIface] = useState('');
  const [series, setSeries] = useState<{ hours: number; iface: string; bucketSeconds: number; toMs: number; samples: MetricPoint[] } | null>(null);
  const [live, setLive] = useState<LiveTelemetryStatus | null>(null);

  const siteId = overview.activeSite.id;
  const lastSyncAt = overview.appliance.lastSyncAt;
  const isSonic = vendor === 'sonicwall';

  // Outro firewall tem outras interfaces
  useEffect(() => {
    setIface('');
    setSeries(null);
    setLive(null);
  }, [vendor, siteId]);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const q = `hours=${hours}${iface ? `&iface=${encodeURIComponent(iface)}` : ''}`;
        const res = await fetch(vendorApiUrl(vendor, `/metrics?${q}`));
        if (!res.ok || cancelled) return;
        const data = (await res.json()) as { bucketSeconds: number; samples: MetricPoint[]; live: LiveTelemetryStatus };
        if (cancelled) return;
        setSeries({ hours, iface, bucketSeconds: data.bucketSeconds, toMs: Date.now(), samples: data.samples || [] });
        setLive(data.live ?? null);
      } catch {
        // mantém o último conjunto exibido
      }
    };
    void load();
    const timer = setInterval(() => void load(), 60_000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [vendor, siteId, hours, iface, lastSyncAt]);

  // Valores do momento, entre uma atualização do gráfico e outra
  useEffect(() => {
    if (!isSonic) return undefined;
    let cancelled = false;
    const timer = setInterval(async () => {
      try {
        const res = await fetch(vendorApiUrl(vendor, `/metrics/live${iface ? `?iface=${encodeURIComponent(iface)}` : ''}`));
        if (res.ok && !cancelled) setLive((await res.json()) as LiveTelemetryStatus);
      } catch {
        // tenta de novo no próximo ciclo
      }
    }, 15_000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [vendor, siteId, iface, isSonic]);

  const sync = overview.sync;
  const changes = overview.configChanges ?? [];
  const hasConnection = Boolean(overview.activeSite.connection.host);

  const autoSyncOn =
    Boolean(sync && sync.autoSyncMinutes > 0) && overview.activeSite.connection.hasSavedPassword;
  const failing = Boolean(sync?.lastError);

  const data = useMemo(() => (series ? fillTimeline(series.samples, series.bucketSeconds) : []), [series]);
  const range = series?.hours ?? hours;
  const toMs = series?.toMs ?? Date.now();
  const domain: [number, number] = [toMs - range * 3_600_000, toMs];
  const ticks = axisTicks(domain[0], domain[1], range);
  const firstMs = data[0]?.t;
  const startsLate = firstMs !== undefined && firstMs - domain[0] > Math.max(range * 3_600_000 * 0.1, 15 * 60_000);
  const hasResources = data.some((d) => d.cpu !== null || d.mem !== null);
  const hasBand = data.some((d) => d.rx !== null);
  const bandName = iface || 'WAN';
  const ifaceNames = (overview.telemetry?.interfaces ?? [])
    .filter((i) => i.rxBytes > 0 || i.txBytes > 0)
    .map((i) => ({ name: i.name, zone: i.zone }));
  const bucketLabel = !series ? '' : series.bucketSeconds < 3600 ? `${series.bucketSeconds / 60} min` : `${series.bucketSeconds / 3600} h`;

  // Sem conexão de API e sem histórico não há o que mostrar
  if (!hasConnection && data.length === 0 && changes.length === 0) return null;

  return (
    <section
      aria-label="Histórico de recursos e coleta contínua"
      className="bg-white border border-[var(--fw-border)] rounded-lg p-4 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 min-w-0">
          <Activity className="w-4 h-4 text-[var(--fw-accent)] shrink-0" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-[var(--fw-heading)]">
            Coleta Contínua — Recursos e Banda WAN
          </h2>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {isSonic && ifaceNames.length > 0 && (
            <select
              aria-label="Interface do gráfico de banda"
              value={iface}
              onChange={(e) => setIface(e.target.value)}
              className="px-2 py-1 rounded border text-xs bg-white text-[var(--fw-text-body)] border-[var(--fw-border)]"
            >
              <option value="">Todas as WAN</option>
              {ifaceNames.map((i) => (
                <option key={i.name} value={i.name}>
                  {i.name}
                  {i.zone && i.zone !== '-' ? ` (${i.zone})` : ''}
                </option>
              ))}
            </select>
          )}
          {RANGES.map((r) => (
            <button
              key={r.hours}
              type="button"
              onClick={() => setHours(r.hours)}
              className={`px-2.5 py-1 rounded border text-xs font-medium ${
                hours === r.hours
                  ? 'bg-[var(--fw-accent)] text-white border-[var(--fw-accent)]'
                  : 'bg-white text-[var(--fw-text-body)] border-[var(--fw-border)] hover:bg-[var(--fw-bg)]'
              }`}
            >
              {r.label}
            </button>
          ))}
        </div>
      </div>

      <p className="text-xs text-[var(--fw-text-muted)] inline-flex flex-wrap items-center gap-1.5">
        {failing ? (
          <AlertTriangle className="w-3.5 h-3.5 text-red-700" aria-hidden="true" />
        ) : (
          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-700" aria-hidden="true" />
        )}
        {autoSyncOn
          ? `Sincronização automática a cada ${sync?.autoSyncMinutes} min`
          : 'Sincronização automática desligada (salve a credencial e defina o intervalo em Conexão)'}
        {' · '}última coleta com sucesso: {formatDateTime(lastSyncAt)}
        {failing && (
          <span className="text-red-700 font-medium">
            {' · '}
            {sync?.consecutiveFailures} falha(s) seguida(s): {sync?.lastError}
          </span>
        )}
      </p>

      {isSonic && (
        <p className="text-xs text-[var(--fw-text-muted)]">
          {live?.source === 'snmp'
            ? 'Leitura por SNMP a cada 15 s.'
            : live?.source === 'api'
              ? 'Banda lida pela API a cada minuto.'
              : 'Aguardando a primeira leitura contínua.'}
          {bucketLabel && ` Cada ponto do gráfico é a média de ${bucketLabel}.`}
          {startsLate && ` Há histórico gravado a partir de ${formatDateTime(new Date(firstMs).toISOString())}.`}
          {live?.snmpError && <span className="text-red-700 font-medium"> {live.snmpError}</span>}
        </p>
      )}

      {data.length < 2 ? (
        <p className="text-xs text-[var(--fw-text-muted)] bg-[var(--fw-surface)] border border-[var(--fw-border)] rounded-md px-4 py-3">
          Ainda não há amostras suficientes neste período. Cada leitura do firewall registra um
          ponto de CPU, memória, conexões e banda.
        </p>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          <div>
            <ChipLegend items={[{ color: GRAD.p95[0], label: 'CPU', value: shown(live?.cpuPercent, fmtPct) }, { color: GRAD.requests[1], label: 'Memória', value: shown(live?.memoryPercent, fmtPct) }]} />
            {!hasResources ? (
              <p className="text-xs text-[var(--fw-text-muted)] bg-[var(--fw-surface)] border border-[var(--fw-border)] rounded-md px-4 py-3">
                {isSonic
                  ? live?.snmpEnabled
                    ? 'Nenhuma leitura de CPU e memória neste período.'
                    : 'Este SonicWall não informa CPU e memória pela API. Configure o SNMP em Localidades & Linux para ver esses dados.'
                  : 'O firewall não informou CPU e memória neste período.'}
              </p>
            ) : (
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                  <SeriesDefs id="res" series={[{ key: 'requests', fill: true }, { key: 'p95', fill: true }]} />
                  <CartesianGrid strokeDasharray="2 6" stroke="var(--fw-border)" vertical={false} />
                  <XAxis dataKey="t" type="number" scale="time" domain={domain} ticks={ticks} allowDataOverflow tickFormatter={(v: number) => formatTick(v, range)} tick={AXIS_TICK} tickLine={false} axisLine={false} minTickGap={24} />
                  <YAxis domain={[0, 100]} tick={AXIS_TICK} tickLine={false} axisLine={false} unit="%" />
                  <Tooltip cursor={{ stroke: 'var(--fw-border-strong)', strokeDasharray: '3 4' }} content={(p) => (
                    <ChartTip active={p.active} payload={p.payload as unknown as TipRow[]} title={(r) => formatDateTime(new Date(Number(r.t)).toISOString())}
                      rows={{ cpu: { name: 'CPU', color: GRAD.p95[0], fmt: (v) => `${v.toFixed(0)}%` }, mem: { name: 'Memória', color: GRAD.requests[1], fmt: (v) => `${v.toFixed(0)}%` } }} />
                  )} />
                  <Area className="glow-amber" type="monotone" dataKey="cpu" name="CPU" stroke={strokeFor('p95-s-res', data.map((d) => d.cpu ?? null), GRAD.p95[0])} fill="url(#p95-f-res)" fillOpacity={0.5} dot={false} strokeWidth={2.25} isAnimationActive={intro} animationDuration={ANIM_LINE_MS} />
                  <Area className="glow-blue" type="monotone" dataKey="mem" name="Memória" stroke={strokeFor('requests-s-res', data.map((d) => d.mem ?? null), GRAD.requests[1])} fill="url(#requests-f-res)" dot={false} strokeWidth={2.25} isAnimationActive={intro} animationDuration={ANIM_LINE_MS} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
            )}
          </div>
          <div>
            <ChipLegend items={[{ color: GRAD.teal[0], label: `${bandName} entrada`, value: shown(live?.rxMbps, fmtMbps) }, { color: GRAD.violet[0], label: `${bandName} saída`, value: shown(live?.txMbps, fmtMbps) }]} />
            {!hasBand && <p className="text-xs text-[var(--fw-text-muted)]">Sem leitura de banda neste período.</p>}
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                  <SeriesDefs id="wan" series={[{ key: 'teal', fill: true }, { key: 'violet', fill: true }]} />
                  <CartesianGrid strokeDasharray="2 6" stroke="var(--fw-border)" vertical={false} />
                  <XAxis dataKey="t" type="number" scale="time" domain={domain} ticks={ticks} allowDataOverflow tickFormatter={(v: number) => formatTick(v, range)} tick={AXIS_TICK} tickLine={false} axisLine={false} minTickGap={24} />
                  <YAxis tick={AXIS_TICK} tickLine={false} axisLine={false} />
                  <Tooltip cursor={{ stroke: 'var(--fw-border-strong)', strokeDasharray: '3 4' }} content={(p) => (
                    <ChartTip active={p.active} payload={p.payload as unknown as TipRow[]} title={(r) => formatDateTime(new Date(Number(r.t)).toISOString())}
                      rows={{ rx: { name: `${bandName} entrada`, color: GRAD.teal[0], fmt: fmtMbps }, tx: { name: `${bandName} saída`, color: GRAD.violet[0], fmt: fmtMbps } }} />
                  )} />
                  <Area className="glow-teal" type="monotone" dataKey="rx" name="Entrada (Mbps)" stroke={strokeFor('teal-s-wan', data.map((d) => d.rx ?? null), GRAD.teal[0])} fill="url(#teal-f-wan)" dot={false} strokeWidth={2.25} isAnimationActive={intro} animationDuration={ANIM_LINE_MS} />
                  <Area type="monotone" dataKey="tx" name="Saída (Mbps)" stroke={strokeFor('violet-s-wan', data.map((d) => d.tx ?? null), GRAD.violet[0])} fill="url(#violet-f-wan)" dot={false} strokeWidth={2.25} style={{ filter: 'drop-shadow(0 0 5px rgba(167,139,250,0.6))' }} isAnimationActive={intro} animationDuration={ANIM_LINE_MS} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}

      {changes.length > 0 && (
        <div className="border-t border-[var(--fw-border-soft)] pt-3 space-y-1.5">
          <p className="text-xs font-semibold text-[var(--fw-heading)] inline-flex items-center gap-1.5">
            <GitCompareArrows className="w-3.5 h-3.5 text-[var(--fw-accent)]" aria-hidden="true" />
            Mudanças de configuração detectadas entre coletas
          </p>
          <ul className="space-y-1 text-xs text-[var(--fw-text-body)]">
            {changes.slice(0, 5).map((c) => (
              <li key={c.at} className="flex flex-wrap gap-x-2">
                <span className="font-mono tabular-nums text-[var(--fw-text-subtle)]">
                  {formatDateTime(c.at)}
                </span>
                <span>
                  regras +{c.rulesAdded} / -{c.rulesRemoved} / ~{c.rulesModified} · NAT +{c.natsAdded} / -
                  {c.natsRemoved} / ~{c.natsModified}
                </span>
                <span className="text-[var(--fw-text-muted)]">{c.details.slice(0, 4).join(' · ')}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
