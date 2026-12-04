import { useEffect, useMemo } from 'react';
import { Maximize2, Pause, Play, Radar, ShieldAlert, X } from 'lucide-react';
import type { BehaviorCountry, BehaviorIp, BehaviorReport } from '../types.ts';
import { formatBytes } from '../../shared/destinations.ts';
import { countryName, flagEmoji } from '../utils/countryNames.ts';

const fmt = (n: number) => n.toLocaleString('pt-BR');

/** Foto do relatório guardada a cada atualização, para o replay e para as tendências por país. */
export interface BehaviorSnapshot {
  at: string;
  countries: BehaviorCountry[];
  totals: BehaviorReport['totals'];
}

// ---------------------------------------------------------------------------
// Nível de risco (0 a 100)
// ---------------------------------------------------------------------------

export interface RiskFactor {
  label: string;
  points: number;
  max: number;
}

export function riskScore(report: BehaviorReport | null): { score: number; level: string; color: string; factors: RiskFactor[] } {
  if (!report || report.totals.connections === 0) return { score: 0, level: 'Sem dados', color: '#64748b', factors: [] };
  const t = report.totals;
  const threatPts = t.threatConnections > 0 ? Math.min(55, 12 + Math.log10(1 + t.threatConnections) * 14 + (t.threatConnections / t.connections) * 60) : 0;
  const blockedPts = Math.min(20, (t.blocked / t.connections) * 40);
  const threatCountries = report.countries.filter((c) => c.threatIps > 0 && c.code !== report.origin.country).length;
  const spreadPts = Math.min(15, threatCountries * 5);
  const unknownPts = Math.min(10, (t.unknownConnections / t.connections) * 40);
  const factors: RiskFactor[] = [
    { label: 'Contato com IPs em listas de ameaça', points: Math.round(threatPts), max: 55 },
    { label: 'Proporção de conexões bloqueadas', points: Math.round(blockedPts), max: 20 },
    { label: 'Países diferentes com ameaça', points: Math.round(spreadPts), max: 15 },
    { label: 'Destinos sem país identificado', points: Math.round(unknownPts), max: 10 },
  ];
  const score = Math.min(100, Math.round(threatPts + blockedPts + spreadPts + unknownPts));
  const level = score < 25 ? 'Baixo' : score < 50 ? 'Moderado' : score < 75 ? 'Alto' : 'Crítico';
  const color = score < 25 ? '#34d399' : score < 50 ? '#fbbf24' : score < 75 ? '#fb923c' : '#f43f5e';
  return { score, level, color, factors };
}

export function RiskRing({ report, size = 84 }: { report: BehaviorReport | null; size?: number }) {
  const r = riskScore(report);
  const stroke = 9;
  const rad = (size - stroke) / 2;
  const circ = 2 * Math.PI * rad;
  const title = r.factors.map((f) => `${f.label}: ${f.points}/${f.max}`).join('\n');
  return (
    <div className="flex items-center gap-3" title={title || 'Sem dados no período'}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={`Nível de risco ${r.score} de 100, ${r.level}`}>
        <circle cx={size / 2} cy={size / 2} r={rad} fill="none" stroke="var(--fw-border)" strokeWidth={stroke} />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={rad}
          fill="none"
          stroke={r.color}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={`${(r.score / 100) * circ} ${circ}`}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
          style={{ filter: `drop-shadow(0 0 5px ${r.color})`, transition: 'stroke-dasharray 900ms ease-out' }}
        />
        <text x="50%" y="50%" textAnchor="middle" dominantBaseline="central" fontSize={size * 0.3} fontWeight={700} fill="var(--fw-heading)">
          {r.score}
        </text>
      </svg>
      <div className="min-w-0">
        <p className="eyebrow">Nível de risco</p>
        <p className="text-lg font-semibold" style={{ color: r.color }}>
          {r.level}
        </p>
        <p className="text-[10px] text-[var(--fw-text-subtle)]">passe o mouse para ver o cálculo</p>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Mini gráfico
// ---------------------------------------------------------------------------

export function MiniTrend({ values, color = '#38bdf8', w = 120, h = 26 }: { values: number[]; color?: string; w?: number; h?: number }) {
  if (values.length < 2) return <div style={{ height: h }} aria-hidden="true" />;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  const pts = values.map((v, i) => `${((i / (values.length - 1)) * w).toFixed(1)},${(h - 2 - ((v - min) / span) * (h - 4)).toFixed(1)}`);
  return (
    <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} aria-hidden="true">
      <polyline points={pts.join(' ')} fill="none" stroke={color} strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  );
}

/** Série de conexões por país (últimas fotos), só para os países que mais aparecem. */
export function trendByCountry(snaps: BehaviorSnapshot[], limit = 40): Map<string, number[]> {
  const out = new Map<string, number[]>();
  if (snaps.length < 2) return out;
  const last = snaps[snaps.length - 1];
  for (const c of last.countries.slice(0, limit)) {
    out.set(
      c.code,
      snaps.map((s) => s.countries.find((x) => x.code === c.code)?.connections ?? 0)
    );
  }
  return out;
}

// ---------------------------------------------------------------------------
// Painel do país (aberto ao clicar no mapa)
// ---------------------------------------------------------------------------

export function CountryDrawer({
  code,
  report,
  trend,
  onClose,
  onInvestigate,
}: {
  code: string;
  report: BehaviorReport;
  trend: number[] | undefined;
  onClose: () => void;
  onInvestigate: (query: string) => void;
}) {
  const c = report.countries.find((x) => x.code === code);
  const ips = useMemo<BehaviorIp[]>(() => report.ips.filter((i) => i.country === code), [report, code]);
  const asns = useMemo(() => {
    const m = new Map<string, { name: string; conns: number }>();
    for (const ip of ips) {
      const key = ip.asnOrg ? `${ip.asnOrg} (AS${ip.asn})` : 'ASN desconhecido';
      const cur = m.get(key) ?? { name: key, conns: 0 };
      cur.conns += ip.connections;
      m.set(key, cur);
    }
    return [...m.values()].sort((a, b) => b.conns - a.conns).slice(0, 4);
  }, [ips]);
  if (!c) return null;
  const share = report.totals.connections > 0 ? (c.connections / report.totals.connections) * 100 : 0;
  const blockedPct = c.connections > 0 ? (c.blocked / c.connections) * 100 : 0;
  const topIps = ips.slice(0, 5);
  return (
    <aside
      className="absolute top-2 right-2 bottom-2 z-20 w-72 max-w-[85%] overflow-y-auto rounded-xl border border-[var(--fw-border-strong)] bg-[var(--fw-bg)]/95 p-3 text-xs shadow-2xl backdrop-blur"
      aria-label={`Detalhes de ${countryName(code)}`}
    >
      <div className="flex items-start justify-between gap-2">
        <div>
          <p className="text-2xl leading-none">{flagEmoji(code)}</p>
          <h3 className="mt-1 text-sm font-semibold text-[var(--fw-heading)]">{countryName(code)}</h3>
        </div>
        <button type="button" onClick={onClose} aria-label="Fechar painel do país" className="p-1 text-[var(--fw-text-subtle)] hover:text-[var(--fw-heading)]">
          <X className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>

      <div className="mt-3 grid grid-cols-2 gap-2">
        <div className="rounded-lg bg-[var(--fw-surface-alt)] p-2">
          <p className="eyebrow">Conexões</p>
          <p className="text-base font-semibold tabular-nums text-[var(--fw-heading)]">{fmt(c.connections)}</p>
        </div>
        <div className="rounded-lg bg-[var(--fw-surface-alt)] p-2">
          <p className="eyebrow">Bloqueadas</p>
          <p className="text-base font-semibold tabular-nums text-amber-500">{blockedPct.toFixed(0)}%</p>
        </div>
        <div className="rounded-lg bg-[var(--fw-surface-alt)] p-2">
          <p className="eyebrow">IPs</p>
          <p className="text-base font-semibold tabular-nums text-[var(--fw-heading)]">{fmt(c.ips)}</p>
        </div>
        <div className="rounded-lg bg-[var(--fw-surface-alt)] p-2">
          <p className="eyebrow">Volume</p>
          <p className="text-base font-semibold tabular-nums text-[var(--fw-heading)]">{formatBytes(c.bytes)}</p>
        </div>
      </div>

      <div className="mt-3">
        <div className="flex justify-between text-[10px] text-[var(--fw-text-muted)]">
          <span>Participação no tráfego externo</span>
          <span className="tabular-nums">{share.toFixed(1)}%</span>
        </div>
        <div className="mt-1 h-1.5 rounded-full bg-[var(--fw-border)] overflow-hidden">
          <div className="h-full rounded-full" style={{ width: `${Math.max(2, share)}%`, background: 'linear-gradient(90deg,#3b82f6,#22d3ee)' }} />
        </div>
      </div>

      {trend && trend.length > 1 && (
        <div className="mt-3">
          <p className="text-[10px] text-[var(--fw-text-muted)]">Tendência (desde que a tela foi aberta)</p>
          <MiniTrend values={trend} w={236} h={34} />
        </div>
      )}

      {c.threatIps > 0 && (
        <p className="mt-3 inline-flex items-center gap-1.5 rounded-md bg-red-500/10 px-2 py-1 font-semibold text-red-500">
          <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" /> {fmt(c.threatIps)} IP(s) em lista de ameaça
        </p>
      )}

      {asns.length > 0 && (
        <div className="mt-3">
          <p className="eyebrow">Principais redes (ASN)</p>
          <ul className="mt-1 space-y-1">
            {asns.map((a) => (
              <li key={a.name} className="flex justify-between gap-2">
                <span className="truncate text-[var(--fw-text-body)]" title={a.name}>
                  {a.name}
                </span>
                <span className="tabular-nums text-[var(--fw-text-muted)]">{fmt(a.conns)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {topIps.length > 0 && (
        <div className="mt-3">
          <p className="eyebrow">IPs mais ativos</p>
          <ul className="mt-1 space-y-1">
            {topIps.map((ip) => (
              <li key={ip.ip} className="flex items-center justify-between gap-2">
                <button type="button" onClick={() => onInvestigate(ip.ip)} className="font-mono hover:underline" title="Investigar nos logs">
                  {ip.ip}
                </button>
                <span className="flex items-center gap-1.5">
                  {ip.categories.length > 0 && <span className="rounded bg-red-500/15 px-1 text-[10px] font-semibold text-red-500">ameaça</span>}
                  <span className="tabular-nums text-[var(--fw-text-muted)]">{fmt(ip.connections)}</span>
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="mt-3 text-[10px] text-[var(--fw-text-subtle)]">A lista completa de IPs está abaixo do mapa.</p>
    </aside>
  );
}

// ---------------------------------------------------------------------------
// Replay da sessão
// ---------------------------------------------------------------------------

export function ReplayBar({
  snaps,
  index,
  playing,
  onIndex,
  onPlaying,
  onExit,
}: {
  snaps: BehaviorSnapshot[];
  index: number;
  playing: boolean;
  onIndex: (i: number) => void;
  onPlaying: (p: boolean) => void;
  onExit: () => void;
}) {
  const snap = snaps[Math.min(index, snaps.length - 1)];
  return (
    <div className="mt-3 flex flex-wrap items-center gap-3 rounded-lg border border-[var(--fw-border)] bg-[var(--fw-surface-alt)] px-3 py-2">
      <button
        type="button"
        onClick={() => onPlaying(!playing)}
        aria-label={playing ? 'Pausar o replay' : 'Reproduzir o replay'}
        className="grid place-items-center w-7 h-7 rounded-full bg-[var(--fw-accent-mid)] text-white"
      >
        {playing ? <Pause className="w-3.5 h-3.5" aria-hidden="true" /> : <Play className="w-3.5 h-3.5" aria-hidden="true" />}
      </button>
      <input
        type="range"
        min={0}
        max={Math.max(0, snaps.length - 1)}
        value={Math.min(index, snaps.length - 1)}
        onChange={(e) => {
          onPlaying(false);
          onIndex(Number(e.target.value));
        }}
        aria-label="Momento do replay"
        className="flex-1 min-w-40 accent-[var(--fw-accent-mid)]"
      />
      <span className="text-[11px] tabular-nums text-[var(--fw-heading)]">
        {snap ? new Date(snap.at).toLocaleTimeString('pt-BR') : '--'} · {snap ? fmt(snap.totals.connections) : 0} conexões
      </span>
      <button type="button" onClick={onExit} className="text-[11px] font-semibold text-[var(--fw-accent-mid)] hover:underline">
        Voltar ao vivo
      </button>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Modo TV
// ---------------------------------------------------------------------------

export function BehaviorTv({
  report,
  map,
  onClose,
}: {
  report: BehaviorReport | null;
  map: React.ReactNode;
  onClose: () => void;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    const onFs = () => {
      if (!document.fullscreenElement) onClose();
    };
    document.addEventListener('fullscreenchange', onFs);
    return () => {
      window.removeEventListener('keydown', onKey);
      document.removeEventListener('fullscreenchange', onFs);
      if (document.fullscreenElement) void document.exitFullscreen().catch(() => undefined);
    };
  }, [onClose]);
  const t = report?.totals;
  const top = (report?.countries ?? []).filter((c) => c.code !== report?.origin.country).slice(0, 6);
  const max = top[0]?.connections ?? 1;
  const threats = (report?.threats ?? []).slice(0, 5);
  return (
    <div className="fixed inset-0 z-[80] overflow-auto bg-[#08111d] text-slate-100 p-5" role="dialog" aria-label="Behavior em modo TV">
      <div className="mx-auto max-w-[1800px]">
        <header className="flex items-center justify-between gap-3">
          <h2 className="inline-flex items-center gap-2 text-lg font-semibold">
            <Radar className="w-5 h-5 text-[#ff9900]" aria-hidden="true" /> Behavior · tráfego ao vivo
          </h2>
          <button type="button" onClick={onClose} className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 px-3 py-1.5 text-xs hover:bg-slate-800">
            <X className="w-3.5 h-3.5" aria-hidden="true" /> Sair (Esc)
          </button>
        </header>
        <div className="mt-4 grid gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
          <div className="rounded-xl border border-slate-700/60 bg-slate-900/40 p-3">{map}</div>
          <div className="space-y-4">
            <div className="rounded-xl border border-slate-700/60 bg-slate-900/40 p-4">
              <RiskRing report={report} size={110} />
            </div>
            <div className="grid grid-cols-2 gap-3">
              {[
                ['Conexões', fmt(t?.connections ?? 0), '#38bdf8'],
                ['Países', fmt(t?.countries ?? 0), '#2dd4bf'],
                ['Bloqueadas', fmt(t?.blocked ?? 0), '#fbbf24'],
                ['Ameaças', fmt(t?.threatConnections ?? 0), '#f87171'],
              ].map(([label, value, color]) => (
                <div key={label} className="rounded-xl border border-slate-700/60 bg-slate-900/40 p-3">
                  <p className="text-[10px] uppercase tracking-[0.14em] text-slate-400">{label}</p>
                  <p className="text-3xl font-bold tabular-nums" style={{ color }}>
                    {value}
                  </p>
                </div>
              ))}
            </div>
            <div className="rounded-xl border border-slate-700/60 bg-slate-900/40 p-4">
              <p className="text-[10px] uppercase tracking-[0.14em] text-slate-400">Destinos mais acessados</p>
              <ul className="mt-2 space-y-2 text-sm">
                {top.map((c) => (
                  <li key={c.code}>
                    <div className="flex justify-between">
                      <span>
                        {flagEmoji(c.code)} {countryName(c.code)}
                      </span>
                      <span className="tabular-nums text-slate-300">{fmt(c.connections)}</span>
                    </div>
                    <div className="mt-1 h-1.5 rounded-full bg-slate-700 overflow-hidden">
                      <div className="h-full rounded-full" style={{ width: `${Math.max(3, (c.connections / max) * 100)}%`, background: 'linear-gradient(90deg,#3b82f6,#22d3ee)' }} />
                    </div>
                  </li>
                ))}
              </ul>
            </div>
            {threats.length > 0 && (
              <div className="rounded-xl border border-red-500/40 bg-red-950/20 p-4">
                <p className="text-[10px] uppercase tracking-[0.14em] text-red-300">IPs em listas de ameaça</p>
                <ul className="mt-2 space-y-1 text-sm">
                  {threats.map((ip) => (
                    <li key={ip.ip} className="flex justify-between gap-2">
                      <span className="font-mono">{ip.ip}</span>
                      <span className="text-slate-300">
                        {flagEmoji(ip.country ?? '')} {fmt(ip.connections)}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export function TvButton({ onClick }: { onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold border border-[var(--fw-border-strong)] rounded-md text-[var(--fw-text-body)] hover:text-[var(--fw-heading)]"
    >
      <Maximize2 className="w-3.5 h-3.5" aria-hidden="true" /> Modo TV
    </button>
  );
}
