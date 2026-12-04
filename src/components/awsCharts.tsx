/** Gráficos do painel do ALB (usados na tela normal e no modo TV). */
import { useId } from 'react';
import { AXIS_TICK, ChartTip, ChipLegend, GRAD, SeriesDefs, latestMarker, strokeFor, useIntroAnimation, type TipRow, ANIM_BAR_MS, ANIM_LINE_MS, RangeHint, useRangeDrag, type TimeRangePick } from './chartKit.tsx';
export { AXIS_TICK, ChartTip, GRAD, SeriesDefs, useIntroAnimation, type TipRow } from './chartKit.tsx';
import { Area, AreaChart, Bar, CartesianGrid, ComposedChart, Pie, PieChart, ReferenceDot, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { HttpInsights } from '../../shared/httpInsights.ts';
import type { FacetReport, FacetTimelinePoint } from '../../shared/awsFacets.ts';
import { formatBytes } from '../../shared/destinations.ts';

const nf = (n: number): string => n.toLocaleString('pt-BR');
const fmtMs = (ms: number): string => (ms >= 1000 ? `${(ms / 1000).toFixed(ms >= 10_000 ? 0 : 1)} s` : `${ms} ms`);

export const CHART = { requests: '#2f9bff', p95: '#ff9900', errors: '#ff5a4f' };

const STATUS_COLORS = [
  { key: 's2xx', label: '2xx', color: '#14b8a6' },
  { key: 's3xx', label: '3xx', color: '#60a5fa' },
  { key: 's4xx', label: '4xx', color: '#f59e0b' },
  { key: 's5xx', label: '5xx', color: '#ef4444' },
] as const;

const clock = (iso: string, withDay: boolean): string =>
  new Date(iso).toLocaleString('pt-BR', withDay ? { day: '2-digit', hour: '2-digit', minute: '2-digit' } : { hour: '2-digit', minute: '2-digit' });

/**
 * O intervalo mais recente ainda está enchendo (e os logs chegam com atraso): o "valor atual" é o do
 * último intervalo já fechado que tem requisições.
 */
export function latestPoint<T extends { t: string }>(timeline: T[], hasData: (p: T) => boolean): T | null {
  const closed = timeline.slice(0, -1);
  return [...closed].reverse().find(hasData) ?? [...timeline].reverse().find(hasData) ?? null;
}

export const pointTime = (iso: string): string => clock(iso, false);

/** Requisições (área, eixo esquerdo), p95 do tempo total (linha, eixo direito) e erros 5xx (barras). */
export function TrafficChart({ data, height = 230, onSelectRange }: { data: HttpInsights['timeline']; height?: number | `${number}%`; onSelectRange?: TimeRangePick }) {
  const id = useId().replace(/:/g, '');
  const intro = useIntroAnimation();
  const drag = useRangeDrag(data.map((p) => p.t), onSelectRange);
  if (data.length === 0) return <p className="text-xs text-[var(--fw-text-muted)]">Sem dados no período.</p>;
  const withDay = Date.parse(data[data.length - 1].t) - Date.parse(data[0].t) >= 36 * 3_600_000;
  // sem requisições não existe latência: a linha é interrompida em vez de cair para zero
  const rows = data.map((p, i) => ({ i, t: clock(p.t, withDay), req: p.requests, err: p.errors5xx, p95: p.requests > 0 ? p.p95Ms : null }));
  const lp = latestPoint(data, (p) => p.requests > 0);
  const li = lp ? data.indexOf(lp) : rows.length - 1;
  const tip = {
    req: { name: 'Requisições', color: GRAD.requests[1], fmt: nf },
    err: { name: 'Erros 5xx', color: GRAD.errors[0], fmt: nf },
    p95: { name: 'Latência p95', color: GRAD.p95[0], fmt: fmtMs },
  };
  return (
    <div className="flex flex-col min-h-0" style={{ height }}>
      <ChipLegend items={[
        { color: GRAD.requests[1], label: 'Requisições', value: nf(rows[li].req) },
        { color: GRAD.errors[0], label: 'Erros 5xx', value: nf(rows[li].err) },
        { color: GRAD.p95[0], label: 'p95 (eixo direito)', value: rows[li].p95 === null ? undefined : fmtMs(rows[li].p95 as number) },
      ]} />
      <div className="flex-1 min-h-0">
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={rows} margin={{ left: 0, right: 8, top: 18, bottom: 0 }} {...drag.chartProps} style={drag.active ? { cursor: 'crosshair', userSelect: 'none' } : undefined}>
            <SeriesDefs id={id} series={[{ key: 'requests', fill: true }, { key: 'p95' }, { key: 'errors' }]} />
            <CartesianGrid strokeDasharray="2 6" stroke="var(--fw-border)" vertical={false} />
            <XAxis dataKey="i" tickFormatter={(i) => rows[Number(i)]?.t ?? ''} tick={AXIS_TICK} tickLine={false} axisLine={false} minTickGap={36} />
            <YAxis yAxisId="l" tick={AXIS_TICK} tickLine={false} axisLine={false} width={44} allowDecimals={false} />
            <YAxis yAxisId="r" orientation="right" tick={AXIS_TICK} tickLine={false} axisLine={false} width={48} tickFormatter={(v) => fmtMs(Number(v))} />
            <Tooltip cursor={{ stroke: 'var(--fw-border-strong)', strokeDasharray: '3 4' }} content={(p) => <ChartTip active={p.active} payload={p.payload as unknown as TipRow[]} rows={tip} />} />
            <Bar yAxisId="l" dataKey="err" fill={`url(#errors-f-${id})`} radius={[5, 5, 0, 0]} maxBarSize={10} isAnimationActive={intro} animationDuration={ANIM_BAR_MS} />
            <Area className="glow-blue" yAxisId="l" type="monotone" dataKey="req" stroke={strokeFor(`requests-s-${id}`, rows.map((r) => r.req), GRAD.requests[1])} strokeWidth={2.5} fill={`url(#requests-f-${id})`} isAnimationActive={intro} animationDuration={ANIM_LINE_MS} />
            <Area className="glow-amber" yAxisId="r" type="monotone" dataKey="p95" stroke={strokeFor(`p95-s-${id}`, rows.map((r) => r.p95), GRAD.p95[0])} strokeWidth={2} fill="none" dot={false} isAnimationActive={intro} animationDuration={ANIM_LINE_MS} />
            {rows[li].req > 0 && <ReferenceDot yAxisId="l" x={li} y={rows[li].req} r={0} ifOverflow="visible" shape={latestMarker(nf(rows[li].req), GRAD.requests[1])} />}
          {drag.area('l')}
          </ComposedChart>
        </ResponsiveContainer>
      </div>
      {drag.active && <RangeHint />}
    </div>
  );
}

/** Rosca de segmentos arredondados e com degradê, valor em destaque no centro e legenda com quantidades e percentuais. */
export function Donut({ parts, total, center, caption, label, size = 170 }: {
  parts: Array<{ label: string; color: string; value: number }>; total: number; center: string; caption: string; label: string; size?: number;
}) {
  const id = useId().replace(/:/g, '');
  const intro = useIntroAnimation();
  const base = Math.max(1, total);
  const visible = parts.filter((p) => p.value > 0);
  return (
    <div className="flex flex-wrap items-center justify-center gap-6" role="img" aria-label={`${label}: ${parts.map((p) => `${p.label} ${p.value}`).join(', ')}`}>
      <div className="relative shrink-0 donut-glow" style={{ width: size, height: size, ['--glow' as string]: parts[0]?.color }}>
        <PieChart width={size} height={size}>
          <defs>
            {visible.map((p, i) => (
              <linearGradient key={p.label} id={`dn-${id}-${i}`} x1="0" y1="0" x2="1" y2="1">
                <stop offset="0%" stopColor={p.color} />
                <stop offset="100%" stopColor={p.color} stopOpacity={0.62} />
              </linearGradient>
            ))}
          </defs>
          <Pie data={visible.map((p, i) => ({ ...p, fill: `url(#dn-${id}-${i})` }))} dataKey="value" nameKey="label" innerRadius="72%" outerRadius="98%" cornerRadius={visible.length > 1 ? 7 : 0} paddingAngle={visible.length > 1 ? 4 : 0} stroke="none" startAngle={90} endAngle={-270} isAnimationActive={intro} animationDuration={ANIM_LINE_MS} />
          <Tooltip content={(p) => <ChartTip active={p.active} payload={(p.payload as unknown as Array<{ name?: string; value?: number; payload?: { label?: string; color?: string } }>)?.map((x) => ({ dataKey: x.payload?.label, value: x.value, payload: { t: x.payload?.label } }))} rows={Object.fromEntries(parts.map((q) => [q.label, { name: q.label, color: q.color, fmt: nf }]))} />} />
        </PieChart>
        <div className="absolute inset-0 grid place-content-center text-center pointer-events-none">
          <div className="text-[10px] uppercase tracking-[0.14em] text-[var(--fw-text-muted)]">{caption}</div>
          <div className="text-2xl font-bold tabular-nums text-[var(--fw-heading)]">{center}</div>
        </div>
      </div>
      <ul className="space-y-2 text-xs min-w-[170px]">
        {parts.map((p) => (
          <li key={p.label} className="flex items-center gap-2.5">
            <span className="glow-dot" style={{ ['--c' as string]: p.color }} />
            <span className="min-w-7 text-[var(--fw-text-body)]">{p.label}</span>
            <span className="ml-auto tabular-nums text-[var(--fw-heading)] font-semibold">{nf(p.value)}</span>
            <span className="w-12 text-right tabular-nums text-[var(--fw-text-faint)]">{((p.value / base) * 100).toFixed(1)}%</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Rosca das classes de status HTTP. */
export function StatusDonut({ ins, size }: { ins: HttpInsights; size?: number }) {
  const ok = ((ins.status.s2xx + ins.status.s3xx) / Math.max(1, ins.requests)) * 100;
  return (
    <Donut label="Status HTTP" size={size} total={ins.requests} center={`${ok.toFixed(1)}%`} caption="2xx + 3xx"
      parts={STATUS_COLORS.map((c) => ({ label: c.label, color: c.color, value: ins.status[c.key] }))} />
  );
}

/** Cartão de vidro com o total do período, o valor do último intervalo fechado e a tendência luminosa. */
export function KpiCard({ label, value, badge, sub, series, color, big }: {
  label: string; value: string; badge?: string; sub?: string; series: Array<number | null>; color: string; big?: boolean;
}) {
  const id = useId().replace(/:/g, '');
  const intro = useIntroAnimation();
  let lastIdx = -1;
  series.forEach((v, i) => { if (v !== null) lastIdx = i; });
  return (
    <div className="glass-card overflow-hidden flex flex-col" style={{ ['--glow' as string]: color }}>
      <div className="px-4 pt-3.5">
        <div className="eyebrow">{label}</div>
        <div
          className={`${big ? 'text-5xl' : 'text-3xl'} font-bold tabular-nums tracking-tight mt-1 bg-clip-text text-transparent`}
          style={{ backgroundImage: `linear-gradient(180deg, var(--fw-heading) 45%, color-mix(in srgb, var(--fw-heading) 40%, ${color}))` }}
        >
          {value}
        </div>
        {badge && (
          <span className="chip-pill mt-1.5 !py-0.5 !text-[11px] font-mono" style={{ ['--c' as string]: color }}>
            <span className="dot" />{badge}
          </span>
        )}
        {sub && <div className="text-[11px] text-[var(--fw-text-muted)] mt-1.5">{sub}</div>}
      </div>
      <div className="mt-auto" style={{ height: big ? 52 : 42 }} aria-hidden="true">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={series.map((v, i) => ({ i, v }))} margin={{ left: 0, right: 6, top: 6, bottom: 0 }}>
            <defs>
              <linearGradient id={`kpi-${id}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={color} stopOpacity={0.5} />
                <stop offset="100%" stopColor={color} stopOpacity={0} />
              </linearGradient>
            </defs>
            <Area type="monotone" dataKey="v" stroke={color} strokeWidth={2} fill={`url(#kpi-${id})`} dot={(d: { cx?: number; cy?: number; index?: number }) => (
              d.index === lastIdx && d.cx !== undefined && d.cy !== undefined
                ? <circle key="end" cx={d.cx} cy={d.cy} r={3.5} fill="#fff" stroke={color} strokeWidth={2} />
                : <g key={d.index} />
            )} isAnimationActive={intro} animationDuration={ANIM_LINE_MS} style={{ filter: `drop-shadow(0 0 4px ${color})` }} />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

/** Os cartões principais do ALB. */
export function AlbKpis({ ins, big }: { ins: HttpInsights; big?: boolean }) {
  const last = latestPoint(ins.timeline, (p) => p.requests > 0);
  const at = last ? pointTime(last.t) : '';
  const errPct = ins.requests > 0 ? (ins.status.s5xx / ins.requests) * 100 : 0;
  const lastErr = last && last.requests > 0 ? (last.errors5xx / last.requests) * 100 : 0;
  return (
    <>
      <KpiCard big={big} label="Requisições" value={nf(ins.requests)} color={CHART.requests} series={ins.timeline.map((p) => p.requests)}
        badge={last ? `${at} · ${nf(last.requests)}` : undefined} sub={`${nf(ins.hosts.length)} host(s)`} />
      <KpiCard big={big} label="Erros 5xx" value={`${errPct.toFixed(2)}%`} color={CHART.errors} series={ins.timeline.map((p) => p.errors5xx)}
        badge={last ? `${at} · ${lastErr.toFixed(2)}%` : undefined} sub={`${nf(ins.status.s5xx)} no período · 4xx: ${nf(ins.status.s4xx)}`} />
      <KpiCard big={big} label="Latência p95" value={fmtMs(ins.latency.p95Ms)} color={CHART.p95} series={ins.timeline.map((p) => (p.requests > 0 ? p.p95Ms : null))}
        badge={last ? `${at} · ${fmtMs(last.p95Ms)}` : undefined} sub={`p50 ${fmtMs(ins.latency.p50Ms)} · p99 ${fmtMs(ins.latency.p99Ms)}`} />
    </>
  );
}

// ---------------------------------------------------------------------------
// VPC Flow Logs e WAF
// ---------------------------------------------------------------------------

export type FlowKind = 'vpcflow' | 'waf';

export const FLOW_LABELS: Record<FlowKind, { events: string; ok: string; bad: string; rate: string }> = {
  waf: { events: 'Requisições', ok: 'Permitidos', bad: 'Bloqueados', rate: 'Taxa de bloqueio' },
  vpcflow: { events: 'Fluxos', ok: 'Aceitos', bad: 'Rejeitados', rate: 'Taxa de rejeição' },
};

const blockedPct = (p: { allowed: number; blocked: number }): number | null =>
  p.allowed + p.blocked > 0 ? (p.blocked / (p.allowed + p.blocked)) * 100 : null;

/** Permitidos (área) e bloqueados (barras) à esquerda; percentual bloqueado (linha) à direita. */
export function FlowChart({ data, kind, height = 230, onSelectRange }: { data: FacetTimelinePoint[]; kind: FlowKind; height?: number | `${number}%`; onSelectRange?: TimeRangePick }) {
  const id = useId().replace(/:/g, '');
  const intro = useIntroAnimation();
  const drag = useRangeDrag(data.map((p) => p.t), onSelectRange);
  if (data.length === 0) return <p className="text-xs text-[var(--fw-text-muted)]">Sem dados no período.</p>;
  const withDay = Date.parse(data[data.length - 1].t) - Date.parse(data[0].t) >= 36 * 3_600_000;
  // o último intervalo ainda está enchendo: com poucos eventos o percentual saltaria sem significado
  const rows = data.map((p, i) => ({ i, t: clock(p.t, withDay), ok: p.allowed, bad: p.blocked, pct: i === data.length - 1 && data.length > 1 ? null : blockedPct(p) }));
  const labels = FLOW_LABELS[kind];
  const lp = latestPoint(data, (p) => p.allowed + p.blocked > 0);
  const li = lp ? data.indexOf(lp) : rows.length - 1;
  const tip = {
    ok: { name: labels.ok, color: GRAD.requests[1], fmt: nf },
    bad: { name: labels.bad, color: GRAD.errors[0], fmt: nf },
    pct: { name: labels.rate, color: GRAD.p95[0], fmt: (v: number) => `${v.toFixed(1)}%` },
  };
  return (
    <div className="flex flex-col min-h-0" style={{ height }}>
      <ChipLegend items={[
        { color: GRAD.requests[1], label: labels.ok, value: nf(rows[li].ok) },
        { color: GRAD.errors[0], label: labels.bad, value: nf(rows[li].bad) },
        { color: GRAD.p95[0], label: `${labels.rate} (eixo direito)`, value: rows[li].pct === null ? undefined : `${(rows[li].pct as number).toFixed(1)}%` },
      ]} />
      <div className="flex-1 min-h-0">
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={rows} margin={{ left: 0, right: 8, top: 18, bottom: 0 }} {...drag.chartProps} style={drag.active ? { cursor: 'crosshair', userSelect: 'none' } : undefined}>
            <SeriesDefs id={id} series={[{ key: 'requests', fill: true }, { key: 'p95' }, { key: 'errors' }]} />
            <CartesianGrid strokeDasharray="2 6" stroke="var(--fw-border)" vertical={false} />
            <XAxis dataKey="i" tickFormatter={(i) => rows[Number(i)]?.t ?? ''} tick={AXIS_TICK} tickLine={false} axisLine={false} minTickGap={36} />
            <YAxis yAxisId="l" tick={AXIS_TICK} tickLine={false} axisLine={false} width={48} allowDecimals={false} />
            {/* escala fixa: poucos por cento não parecem um pico */}
            <YAxis yAxisId="r" orientation="right" domain={[0, 100]} tick={AXIS_TICK} tickLine={false} axisLine={false} width={44} tickFormatter={(v) => `${v}%`} />
            <Tooltip cursor={{ stroke: 'var(--fw-border-strong)', strokeDasharray: '3 4' }} content={(p) => <ChartTip active={p.active} payload={p.payload as unknown as TipRow[]} rows={tip} />} />
            <Bar yAxisId="l" dataKey="bad" fill={`url(#errors-f-${id})`} radius={[5, 5, 0, 0]} maxBarSize={10} isAnimationActive={intro} animationDuration={ANIM_BAR_MS} />
            <Area className="glow-blue" yAxisId="l" type="monotone" dataKey="ok" stroke={strokeFor(`requests-s-${id}`, rows.map((r) => r.ok), GRAD.requests[1])} strokeWidth={2.5} fill={`url(#requests-f-${id})`} isAnimationActive={intro} animationDuration={ANIM_LINE_MS} />
            <Area className="glow-amber" yAxisId="r" type="monotone" dataKey="pct" stroke={strokeFor(`p95-s-${id}`, rows.map((r) => r.pct), GRAD.p95[0])} strokeWidth={2} fill="none" dot={false} isAnimationActive={intro} animationDuration={ANIM_LINE_MS} />
            {rows[li].ok > 0 && <ReferenceDot yAxisId="l" x={li} y={rows[li].ok} r={0} ifOverflow="visible" shape={latestMarker(nf(rows[li].ok), GRAD.requests[1])} />}
          {drag.area('l')}
          </ComposedChart>
        </ResponsiveContainer>
      </div>
      {drag.active && <RangeHint />}
    </div>
  );
}

export function FlowDonut({ report, kind, size }: { report: FacetReport; kind: FlowKind; size?: number }) {
  const { totals } = report;
  const labels = FLOW_LABELS[kind];
  return (
    <Donut label={`${labels.ok} e ${labels.bad}`} size={size} total={totals.events}
      center={`${((totals.allowed / Math.max(1, totals.events)) * 100).toFixed(1)}%`} caption={labels.ok.toLowerCase()}
      parts={[{ label: labels.ok, color: '#14b8a6', value: totals.allowed }, { label: labels.bad, color: '#ef4444', value: totals.blocked }]} />
  );
}

/** Quatro cartões: três com tendência e o quarto com o volume (VPC) ou a taxa de bloqueio (WAF). */
export function FlowKpis({ report, kind, big }: { report: FacetReport; kind: FlowKind; big?: boolean }) {
  const labels = FLOW_LABELS[kind];
  const { totals, timeline } = report;
  const last = latestPoint(timeline, (p) => p.allowed + p.blocked > 0);
  const badge = (value: string): string | undefined => (last ? `${pointTime(last.t)} · ${value}` : undefined);
  const rate = blockedPct(totals) ?? 0;
  const rateCard = (
    <KpiCard big={big} label={labels.rate} value={`${rate.toFixed(1)}%`} color={CHART.p95} series={timeline.slice(0, -1).map(blockedPct)}
      badge={last ? badge(`${(blockedPct(last) ?? 0).toFixed(1)}%`) : undefined} sub={`fonte: ${report.dataSource === 'database' ? 'banco' : 'memória'}`} />
  );
  return (
    <>
      <KpiCard big={big} label={labels.events} value={nf(totals.events)} color="#a78bfa" series={timeline.map((p) => p.allowed + p.blocked)}
        badge={last ? badge(nf(last.allowed + last.blocked)) : undefined} />
      <KpiCard big={big} label={labels.ok} value={nf(totals.allowed)} color={CHART.requests} series={timeline.map((p) => p.allowed)}
        badge={last ? badge(nf(last.allowed)) : undefined} />
      <KpiCard big={big} label={labels.bad} value={nf(totals.blocked)} color={CHART.errors} series={timeline.map((p) => p.blocked)}
        badge={last ? badge(nf(last.blocked)) : undefined} sub={kind === 'vpcflow' ? `${rate.toFixed(1)}% dos fluxos` : undefined} />
      {kind === 'waf' ? rateCard : (
        <div className="glass-card p-4" style={{ ['--glow' as string]: '#14b8a6' }}>
          <div className="eyebrow">Volume</div>
          <div className={`${big ? 'text-5xl' : 'text-3xl'} font-bold tabular-nums tracking-tight text-[var(--fw-heading)] mt-1`}>{formatBytes(totals.bytes)}</div>
          <div className="text-[11px] text-[var(--fw-text-muted)] mt-1">{nf(totals.packets)} pacotes</div>
          <div className="text-[11px] text-[var(--fw-text-muted)] mt-1">fonte: {report.dataSource === 'database' ? 'banco' : 'memória'}</div>
        </div>
      )}
    </>
  );
}
