import { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Maximize2, Pause, Play, Radar, ShieldAlert, X } from 'lucide-react';
import type { BehaviorCountry, BehaviorFlow, BehaviorHourly, BehaviorIp, BehaviorReport, FirewallVendor, SyslogEvent } from '../types.ts';
import { vendorApiUrl } from '../utils/vendorApi.ts';
import { formatBytes } from '../../shared/destinations.ts';
import { countryName, flagEmoji } from '../utils/countryNames.ts';
import { GRADE_LABEL, POSTURE_COLOR, type PostureResult } from '../utils/posture.ts';
import { groupTvBlocks, mergeTvBlocks, nextTvVendor, trafficExposure, type TvBlock } from '../utils/behaviorSignals.ts';
import { VENDOR_THEMES } from '../utils/vendorTheme.ts';

const fmt = (n: number) => n.toLocaleString('pt-BR');

/** Foto do relatório guardada a cada atualização, para o replay e para as tendências por país. */
export interface BehaviorSnapshot {
  at: string;
  countries: BehaviorCountry[];
  totals: BehaviorReport['totals'];
}

/** Nota de segurança: a mesma da Visão Geral e do Hoje. Quanto maior, melhor. */
export function SecurityScoreRing({ posture, report, size = 72 }: { posture: PostureResult; report: BehaviorReport | null; size?: number }) {
  const known = posture.grade !== 'unknown';
  const color = POSTURE_COLOR[posture.grade];
  const exposure = trafficExposure(report);
  const stroke = size * 0.11;
  const rad = (size - stroke) / 2;
  const circ = 2 * Math.PI * rad;
  return (
    <div className="flex items-center gap-3">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="shrink-0" role="img" aria-label={known ? `Nota de segurança ${posture.score} de 100, ${GRADE_LABEL[posture.grade]}` : 'Nota de segurança sem dados'}>
        <circle cx={size / 2} cy={size / 2} r={rad} fill="none" stroke="var(--fw-border)" strokeWidth={stroke} />
        {known && posture.score > 0 && (
          <circle
            cx={size / 2}
            cy={size / 2}
            r={rad}
            fill="none"
            stroke={color}
            strokeWidth={stroke}
            strokeLinecap="round"
            strokeDasharray={`${(posture.score / 100) * circ} ${circ}`}
            transform={`rotate(-90 ${size / 2} ${size / 2})`}
            style={{ transition: 'stroke-dasharray 900ms ease-out' }}
          />
        )}
        <text x="50%" y="50%" textAnchor="middle" dominantBaseline="central" fontSize={size * 0.3} fontWeight={700} fill="var(--fw-heading)">
          {known ? posture.score : '–'}
        </text>
      </svg>
      <div className="min-w-0">
        <p className="eyebrow">Nota de segurança</p>
        <p className="font-semibold" style={{ color, fontSize: Math.max(16, size * 0.2) }}>
          {GRADE_LABEL[posture.grade]}
        </p>
        <p className="text-[11px] text-[var(--fw-text-subtle)]">
          Exposição do tráfego: <span className="inline-flex items-center gap-1 whitespace-nowrap font-semibold text-[var(--fw-heading)]"><i className="h-2 w-2 rounded-full" style={{ background: exposure.color }} aria-hidden="true" />{exposure.level}</span>
        </p>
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
// Conexões de um IP (busca nos logs) e lista expansível
// ---------------------------------------------------------------------------

type ConnView = 'overview' | 'conns' | 'blocked' | 'ips' | 'volume';

async function fetchIpEvents(vendor: FirewallVendor, ip: string, minutes: number, blockedOnly: boolean, limit: number, signal?: AbortSignal): Promise<SyslogEvent[]> {
  const params = new URLSearchParams({ dstIp: ip, minutes: String(Math.max(1, minutes)), limit: String(Math.max(10, limit)) });
  if (blockedOnly) params.set('action', 'blocked');
  const res = await fetch(vendorApiUrl(vendor, `/syslogs?${params.toString()}`), { signal });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const data = (await res.json()) as { events?: SyslogEvent[] };
  return (data.events ?? []).slice(0, limit);
}

const ACTION_STYLE: Record<string, string> = {
  allow: 'bg-sky-500/15 text-sky-400',
  drop: 'bg-amber-500/15 text-amber-500',
  deny: 'bg-amber-500/15 text-amber-500',
  reset: 'bg-amber-500/15 text-amber-500',
};

function ConnRow({ ev }: { ev: SyslogEvent }) {
  const blocked = ev.action === 'drop' || ev.action === 'deny' || ev.action === 'reset';
  return (
    <li className="rounded-md bg-[var(--fw-surface-alt)] px-2 py-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="tabular-nums text-[var(--fw-text-muted)]">{new Date(ev.timestamp).toLocaleTimeString('pt-BR')}</span>
        <span className={`rounded px-1.5 text-[10px] font-semibold ${ACTION_STYLE[ev.action] ?? 'bg-slate-500/15 text-slate-400'}`}>{blocked ? 'bloqueada' : ev.action}</span>
      </div>
      <p className="mt-0.5 font-mono text-[11px] text-[var(--fw-heading)] break-all">
        {ev.srcIp}
        {ev.srcPort ? `:${ev.srcPort}` : ''} → {ev.dstIp}
        {ev.dstPort ? `:${ev.dstPort}` : ''}
        <span className="text-[var(--fw-text-muted)]"> {ev.protocol}</span>
      </p>
      <p className="text-[10px] text-[var(--fw-text-subtle)] tabular-nums">
        ↑ {formatBytes(ev.bytesSent || 0)} · ↓ {formatBytes(ev.bytesRcvd || 0)}
        {ev.appName ? ` · ${ev.appName}` : ''}
        {ev.ruleRef ? ` · regra ${ev.ruleRef}` : ''}
      </p>
    </li>
  );
}

/** Conexões recentes de um único IP de destino. */
function IpConnections({ vendor, ip, minutes, blockedOnly, onInvestigate, onWhois }: { vendor: FirewallVendor; ip: string; minutes: number; blockedOnly: boolean; onInvestigate: (q: string) => void; onWhois?: (ip: string) => void }) {
  const [events, setEvents] = useState<SyslogEvent[] | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    const ctrl = new AbortController();
    setEvents(null);
    setError(false);
    fetchIpEvents(vendor, ip, minutes, blockedOnly, 12, ctrl.signal)
      .then(setEvents)
      .catch((e) => {
        if ((e as Error).name !== 'AbortError') setError(true);
      });
    return () => ctrl.abort();
  }, [vendor, ip, minutes, blockedOnly]);
  return (
    <div className="mt-1.5">
      {error && <p className="text-red-500">Não foi possível buscar as conexões.</p>}
      {!error && events === null && <p className="text-[var(--fw-text-muted)]">Buscando conexões…</p>}
      {events && events.length === 0 && <p className="text-[var(--fw-text-muted)]">Nenhuma conexão encontrada no período.</p>}
      {events && events.length > 0 && (
        <ul className="space-y-1">
          {events.map((ev) => (
            <ConnRow key={ev.id} ev={ev} />
          ))}
        </ul>
      )}
      <button type="button" onClick={() => onInvestigate(ip)} className="mt-1.5 text-[11px] font-semibold text-[var(--fw-accent-mid)] hover:underline">
        Abrir todas nos Logs
      </button>
      {onWhois && (
        <button type="button" onClick={() => onWhois(ip)} className="ml-3 mt-1.5 text-[11px] font-semibold text-[var(--fw-accent-mid)] hover:underline">
          Quem é este IP (WHOIS)
        </button>
      )}
    </div>
  );
}

/** Conexões recentes dos IPs mais ativos do país, juntas e em ordem de horário. */
function CountryFeed({ vendor, ips, minutes, blockedOnly }: { vendor: FirewallVendor; ips: BehaviorIp[]; minutes: number; blockedOnly: boolean }) {
  const [events, setEvents] = useState<SyslogEvent[] | null>(null);
  const key = ips.map((i) => i.ip).join(',');
  useEffect(() => {
    const ctrl = new AbortController();
    setEvents(null);
    Promise.all(ips.map((i) => fetchIpEvents(vendor, i.ip, minutes, blockedOnly, 6, ctrl.signal).catch(() => [] as SyslogEvent[])))
      .then((all) => {
        if (!ctrl.signal.aborted) setEvents(all.flat().sort((a, b) => b.timestamp.localeCompare(a.timestamp)).slice(0, 25));
      });
    return () => ctrl.abort();
  }, [vendor, key, minutes, blockedOnly]); // eslint-disable-line react-hooks/exhaustive-deps
  if (events === null) return <p className="mt-2 text-[var(--fw-text-muted)]">Buscando conexões…</p>;
  if (events.length === 0) return <p className="mt-2 text-[var(--fw-text-muted)]">Nenhuma conexão encontrada no período.</p>;
  return (
    <ul className="mt-2 space-y-1">
      {events.map((ev) => (
        <ConnRow key={ev.id} ev={ev} />
      ))}
    </ul>
  );
}

// ---------------------------------------------------------------------------
// Painel do país (aberto ao clicar no mapa)
// ---------------------------------------------------------------------------

export function CountryDrawer({
  vendor,
  code,
  report,
  trend,
  onClose,
  onInvestigate,
  onWhois,
}: {
  vendor: FirewallVendor;
  code: string;
  report: BehaviorReport;
  trend: number[] | undefined;
  onClose: () => void;
  onInvestigate: (query: string) => void;
  onWhois?: (ip: string) => void;
}) {
  const [view, setView] = useState<ConnView>('overview');
  const [openIp, setOpenIp] = useState<string | null>(null);
  useEffect(() => {
    setView('overview');
    setOpenIp(null);
  }, [code]);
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
        {(
          [
            ['conns', 'Conexões', fmt(c.connections), 'text-[var(--fw-heading)]'],
            ['blocked', 'Bloqueadas', `${blockedPct.toFixed(0)}%`, 'text-amber-500'],
            ['ips', 'IPs', fmt(c.ips), 'text-[var(--fw-heading)]'],
            ['volume', 'Volume', formatBytes(c.bytes), 'text-[var(--fw-heading)]'],
          ] as Array<[ConnView, string, string, string]>
        ).map(([id, label, value, tone]) => (
          <button
            key={id}
            type="button"
            onClick={() => {
              setView(view === id ? 'overview' : id);
              setOpenIp(null);
            }}
            aria-pressed={view === id}
            title="Clique para ver as conexões relacionadas"
            className={`rounded-lg p-2 text-left transition-colors border ${
              view === id ? 'border-[var(--fw-accent-mid)] bg-[var(--fw-surface)]' : 'border-transparent bg-[var(--fw-surface-alt)] hover:border-[var(--fw-border-strong)]'
            }`}
          >
            <p className="eyebrow">{label}</p>
            <p className={`text-base font-semibold tabular-nums ${tone}`}>{value}</p>
          </button>
        ))}
      </div>

      {view === 'overview' && <p className="mt-2 text-[10px] text-[var(--fw-text-subtle)]">Clique em um dos números para ver as conexões relacionadas.</p>}

      {(view === 'conns' || view === 'blocked') && (
        <div className="mt-3">
          <p className="eyebrow">{view === 'blocked' ? 'Conexões bloqueadas recentes' : 'Conexões recentes'}</p>
          <p className="text-[10px] text-[var(--fw-text-subtle)]">dos {Math.min(5, view === 'blocked' ? ips.filter((i) => i.blocked > 0).length : ips.length)} IPs mais ativos do país</p>
          <CountryFeed
            vendor={vendor}
            ips={(view === 'blocked' ? [...ips].filter((i) => i.blocked > 0).sort((a, b) => b.blocked - a.blocked) : ips).slice(0, 5)}
            minutes={report.minutes}
            blockedOnly={view === 'blocked'}
          />
        </div>
      )}

      {(view === 'ips' || view === 'volume') && (
        <div className="mt-3">
          <p className="eyebrow">{view === 'volume' ? 'IPs por volume de dados' : 'IPs do país'}</p>
          <ul className="mt-1 space-y-1">
            {[...ips]
              .sort((a, b) => (view === 'volume' ? b.bytes - a.bytes : b.connections - a.connections))
              .slice(0, 30)
              .map((ip) => (
                <li key={ip.ip} className="rounded-md border border-[var(--fw-border)] px-2 py-1.5">
                  <button type="button" onClick={() => setOpenIp(openIp === ip.ip ? null : ip.ip)} aria-expanded={openIp === ip.ip} className="flex w-full items-center justify-between gap-2 text-left">
                    <span className="font-mono">{ip.ip}</span>
                    <span className="flex items-center gap-1.5 tabular-nums text-[var(--fw-text-muted)]">
                      {ip.categories.length > 0 && <span className="rounded bg-red-500/15 px-1 text-[10px] font-semibold text-red-500">ameaça</span>}
                      {view === 'volume' ? formatBytes(ip.bytes) : `${fmt(ip.connections)} conex.`}
                    </span>
                  </button>
                  {ip.asnOrg && <p className="text-[10px] text-[var(--fw-text-subtle)] truncate">{ip.asnOrg} (AS{ip.asn})</p>}
                  {openIp === ip.ip && <IpConnections vendor={vendor} ip={ip.ip} minutes={report.minutes} blockedOnly={false} onInvestigate={onInvestigate} onWhois={onWhois} />}
                </li>
              ))}
            {ips.length === 0 && <li className="text-[var(--fw-text-muted)]">Sem IPs detalhados para este país no período.</li>}
          </ul>
        </div>
      )}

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

const TV_ROTATE_MS = 45_000;
const TV_EMPTY_MS = 10_000;
const TV_THEME = {
  '--fw-heading': '#f1f5f9',
  '--fw-text-body': '#cbd5e1',
  '--fw-text-muted': '#94a3b8',
  '--fw-text-subtle': '#94a3b8',
  '--fw-border': '#26374d',
  '--fw-border-strong': '#3b4f69',
  '--fw-surface-alt': '#16263a',
} as React.CSSProperties;

function readTvRotation(): { on: boolean; skip: FirewallVendor[] } {
  try {
    const v = JSON.parse(localStorage.getItem('fwaudit:tv-rotation') ?? '{}') as { on?: unknown; skip?: unknown };
    return { on: v.on === true, skip: Array.isArray(v.skip) ? (v.skip as FirewallVendor[]) : [] };
  } catch {
    return { on: false, skip: [] };
  }
}

export function BehaviorTv({
  report,
  posture,
  flows,
  map,
  vendor,
  vendors,
  siteName,
  periodLabel,
  error,
  onSelectVendor,
  onClose,
}: {
  report: BehaviorReport | null;
  posture: PostureResult;
  flows: BehaviorFlow[];
  map: React.ReactNode;
  vendor: FirewallVendor;
  vendors: FirewallVendor[];
  siteName?: string;
  periodLabel: string;
  error: string | null;
  onSelectVendor: (vendor: FirewallVendor) => void;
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

  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const [rotation, setRotation] = useState(readTvRotation);
  const saveRotation = (next: { on: boolean; skip: FirewallVendor[] }) => {
    setRotation(next);
    try {
      localStorage.setItem('fwaudit:tv-rotation', JSON.stringify(next));
    } catch {
      /* ignore */
    }
  };
  const selectRef = useRef(onSelectVendor);
  selectRef.current = onSelectVendor;
  const empty = report?.totals.connections === 0;
  const upcoming = rotation.on ? nextTvVendor(vendors, rotation.skip, vendor) : null;
  useEffect(() => {
    if (!upcoming) return;
    const id = window.setTimeout(() => selectRef.current(upcoming), empty ? TV_EMPTY_MS : TV_ROTATE_MS);
    return () => window.clearTimeout(id);
  }, [upcoming, vendor, empty]);

  const [blocks, setBlocks] = useState<TvBlock[]>([]);
  useEffect(() => setBlocks([]), [vendor]);
  useEffect(() => {
    if (flows.length) setBlocks((prev) => mergeTvBlocks(prev, flows));
  }, [flows]);

  const t = report?.totals;
  const blockedCountries = (report?.countries ?? []).filter((c) => c.blocked > 0).sort((a, b) => b.blocked - a.blocked).slice(0, 5);
  const maxBlocked = blockedCountries[0]?.blocked ?? 1;
  const threats = (report?.threats ?? []).slice(0, 4);
  const stale = !!report && now - Date.parse(report.generatedAt) > 60_000;
  const panel = 'rounded-xl border border-slate-700/60 bg-slate-900/40';
  const heading = 'text-xs font-semibold uppercase tracking-[0.12em] text-slate-400';

  // Direto no <body>: dentro da tela, o espaçamento entre blocos deixava uma faixa do painel aparecendo embaixo.
  return createPortal(
    <div className="fixed inset-0 z-[1000] flex flex-col gap-4 overflow-auto bg-[#08111d] p-4 text-slate-100 xl:overflow-hidden" style={TV_THEME} role="dialog" aria-modal="true" aria-label="Behavior em modo TV">
      <header className="flex shrink-0 flex-wrap items-center gap-x-5 gap-y-2">
        <div>
          <h2 className="inline-flex items-center gap-2 text-xl font-semibold">
            <Radar className="h-5 w-5 text-[#ff9900]" aria-hidden="true" /> {VENDOR_THEMES[vendor].label}
            {siteName ? <span className="font-normal text-slate-400">· {siteName}</span> : null}
          </h2>
          <p className={`text-xs ${stale || error ? 'font-semibold text-amber-400' : 'text-slate-400'}`} role="status">
            {report ? `${stale ? 'Dados podem estar desatualizados' : `Últimos ${periodLabel}`} · atualizado às ${new Date(report.generatedAt).toLocaleTimeString('pt-BR')}` : 'Carregando…'}
            {error ? ` · ${error}` : ''}
          </p>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-3">
          {vendors.length > 1 && (
            <>
              <div className="flex gap-1 rounded-md bg-slate-800/70 p-1" role="group" aria-label="Ambiente">
                {vendors.map((v) => (
                  <button key={v} type="button" onClick={() => onSelectVendor(v)} aria-pressed={v === vendor} className={`rounded px-3 py-1 text-xs font-semibold ${v === vendor ? 'bg-slate-100 text-slate-900' : 'text-slate-300 hover:text-white'}`}>
                    {VENDOR_THEMES[v].label}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => saveRotation({ ...rotation, on: !rotation.on })}
                aria-pressed={rotation.on}
                title="Troca de ambiente a cada 45 segundos"
                className={`rounded-md border px-3 py-1.5 text-xs font-semibold ${rotation.on ? 'border-sky-400 bg-sky-400/15 text-sky-300' : 'border-slate-600 text-slate-300 hover:bg-slate-800'}`}
              >
                Rodízio {rotation.on ? 'ligado' : 'desligado'}
              </button>
              {rotation.on &&
                vendors.map((v) => (
                  <label key={v} className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-300">
                    <input
                      type="checkbox"
                      checked={!rotation.skip.includes(v)}
                      onChange={(e) => saveRotation({ ...rotation, skip: e.target.checked ? rotation.skip.filter((x) => x !== v) : [...rotation.skip, v] })}
                      aria-label={`Incluir ${VENDOR_THEMES[v].label} no rodízio`}
                    />
                    {VENDOR_THEMES[v].label}
                  </label>
                ))}
            </>
          )}
          <time className="text-3xl font-semibold tabular-nums">{new Date(now).toLocaleTimeString('pt-BR')}</time>
          <button type="button" onClick={onClose} className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 px-3 py-1.5 text-xs hover:bg-slate-800">
            <X className="h-3.5 w-3.5" aria-hidden="true" /> Sair (Esc)
          </button>
        </div>
      </header>

      <div className="grid min-h-0 flex-1 gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(340px,24vw)]">
        <div className="flex min-h-0 min-w-0 flex-col gap-4">
          <div className="h-[60vh] min-h-0 xl:h-auto xl:flex-1">{map}</div>
          <div className="grid shrink-0 grid-cols-2 gap-4 md:grid-cols-4">
            {[
              [vendor === 'aws' ? 'Requisições' : 'Conexões', t?.connections, '#38bdf8'],
              ['Bloqueadas', t?.blocked, '#fbbf24'],
              ['Ameaças', t?.threatConnections, '#f87171'],
              ['Países', t?.countries, '#2dd4bf'],
            ].map(([label, value, color]) => (
              <div key={label as string} className={`${panel} px-4 py-3`}>
                <p className={heading}>{label}</p>
                <p className="font-bold leading-tight tabular-nums" style={{ color: color as string, fontSize: 'clamp(2rem, 3.2vw, 4rem)' }}>
                  {value === undefined ? '…' : fmt(value as number)}
                </p>
              </div>
            ))}
          </div>
        </div>

        <div className="flex min-h-0 flex-col gap-4 xl:overflow-hidden">
          <div className={`${panel} shrink-0 p-4`}>
            <SecurityScoreRing posture={posture} report={report} size={116} />
          </div>
          <div className={`${panel} shrink-0 p-4`}>
            <p className={heading}>Países mais bloqueados</p>
            {blockedCountries.length === 0 ? (
              <p className="mt-2 text-sm text-slate-400">{report ? 'Nenhum bloqueio com país identificado no período.' : 'Carregando…'}</p>
            ) : (
              <ul className="mt-2 space-y-2 text-base">
                {blockedCountries.map((c) => (
                  <li key={c.code}>
                    <div className="flex justify-between gap-3">
                      <span className="truncate">
                        <span className="mr-2">{flagEmoji(c.code)}</span>
                        {countryName(c.code)}
                      </span>
                      <span className="tabular-nums text-amber-300">{fmt(c.blocked)}</span>
                    </div>
                    <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-slate-700">
                      <div className="h-full rounded-full bg-amber-400" style={{ width: `${Math.max(3, (c.blocked / maxBlocked) * 100)}%` }} />
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
          {threats.length > 0 && (
            <div className="shrink-0 rounded-xl border border-red-500/40 bg-red-950/20 p-4">
              <p className="text-xs font-semibold uppercase tracking-[0.12em] text-red-300">IPs em listas de ameaça</p>
              <ul className="mt-2 space-y-1 text-base">
                {threats.map((ip) => (
                  <li key={ip.ip} className="flex justify-between gap-3">
                    <span className="font-mono">
                      <span className="mr-2 inline-block w-6">{flagEmoji(ip.country ?? '')}</span>
                      {ip.ip}
                    </span>
                    <span className="tabular-nums text-slate-300">{fmt(ip.connections)}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          <div className={`${panel} min-h-24 overflow-hidden p-4 xl:flex-1`}>
            <p className={heading}>Últimos bloqueios</p>
            {blocks.length === 0 ? (
              <p className="mt-2 text-sm text-slate-400">Nenhum bloqueio nos eventos mais recentes.</p>
            ) : (
              <ul className="mt-2 space-y-1.5 text-base">
                {groupTvBlocks(blocks).map((b) => (
                  <li key={b.key} className="brain-pop flex items-center gap-3">
                    <span className="tabular-nums text-slate-400">{new Date(b.at).toLocaleTimeString('pt-BR')}</span>
                    <span className="min-w-0 flex-1 truncate">
                      <span className="mr-2">{flagEmoji(b.country)}</span>
                      {countryName(b.country)}
                    </span>
                    {b.count > 1 && <span className="tabular-nums text-sm text-amber-300">{b.count}×</span>}
                    {b.threat && <span className="text-xs font-semibold text-red-300">ameaça</span>}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>,
    document.body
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

// ---------------------------------------------------------------------------
// Relógio de atividade: volume por hora do dia (0-23, no seu fuso)
// ---------------------------------------------------------------------------

const CLOCK_SPANS = [
  { id: '24h', label: '24h', minutes: 1440 },
  { id: '7d', label: '7 dias', minutes: 10080 },
  { id: '30d', label: '30 dias', minutes: 43200 },
] as const;

export function ActivityClock({ vendor, refreshToken, unit = 'conexões' }: { vendor: FirewallVendor; minutes?: number; refreshToken: number; unit?: string }) {
  const [span, setSpan] = useState<(typeof CLOCK_SPANS)[number]['id']>(() => {
    const saved = typeof localStorage !== 'undefined' ? localStorage.getItem('fwaudit:clock-span') : null;
    return CLOCK_SPANS.some((s) => s.id === saved) ? (saved as (typeof CLOCK_SPANS)[number]['id']) : '24h';
  });
  const minutes = CLOCK_SPANS.find((s) => s.id === span)!.minutes;
  const pickSpan = (id: (typeof CLOCK_SPANS)[number]['id']) => {
    setSpan(id);
    try {
      localStorage.setItem('fwaudit:clock-span', id);
    } catch {
      /* ignore */
    }
  };
  const [data, setData] = useState<BehaviorHourly | null>(null);
  const [error, setError] = useState(false);
  const [hover, setHover] = useState<number | null>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    let busy = false;
    setData(null);
    const load = () => {
      if (busy || document.hidden) return;
      busy = true;
      return fetch(vendorApiUrl(vendor, `/behavior/hourly?minutes=${minutes}&tz=${new Date().getTimezoneOffset()}`), { signal: ctrl.signal })
        .then(async (res) => {
          if (!res.ok) throw new Error(String(res.status));
          setData((await res.json()) as BehaviorHourly);
          setError(false);
        })
        .catch((err) => {
          if ((err as Error).name !== 'AbortError') setError(true);
        })
        .finally(() => {
          busy = false;
        });
    };
    void load();
    const id = window.setInterval(load, 60_000);
    return () => {
      ctrl.abort();
      window.clearInterval(id);
    };
  }, [vendor, minutes, refreshToken]);

  const hours = data?.hours ?? Array.from({ length: 24 }, (_, hour) => ({ hour, total: 0, blocked: 0 }));
  const max = Math.max(1, ...hours.map((h) => h.total));
  const sum = hours.reduce((n, h) => n + h.total, 0);
  const peak = hours.reduce((a, b) => (b.total > a.total ? b : a), hours[0]);
  const quiet = hours.reduce((a, b) => (b.total < a.total ? b : a), hours[0]);
  const shown = hover !== null ? hours[hover] : peak;

  const S = 220;
  const c = S / 2;
  const inner = 46;
  const outer = 100;
  const pos = (h: number, r: number) => {
    const a = ((h + 0.5) / 24) * 2 * Math.PI - Math.PI / 2;
    return [c + Math.cos(a) * r, c + Math.sin(a) * r] as const;
  };

  return (
    <section className="glass-card overflow-hidden p-4" style={{ ['--glow' as string]: '#a78bfa' }} aria-label="Relógio de atividade">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="eyebrow">Relógio de atividade</h3>
        <div className="flex items-center gap-2">
          <div className="flex gap-1" role="group" aria-label="Período do relógio">
            {CLOCK_SPANS.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => pickSpan(s.id)}
                aria-pressed={span === s.id}
                className={`rounded-full px-2.5 py-0.5 text-[11px] transition ${span === s.id ? 'bg-[#a78bfa]/20 text-[var(--fw-heading)] ring-1 ring-[#a78bfa]/50' : 'text-[var(--fw-text-subtle)] hover:text-[var(--fw-text-body)]'}`}
              >
                {s.label}
              </button>
            ))}
          </div>
          <span className="text-[11px] text-[var(--fw-text-subtle)]">{data ? '' : 'carregando…'}</span>
        </div>
      </div>
      {error ? (
        <p className="mt-3 text-xs text-red-500">Não foi possível carregar a atividade por hora.</p>
      ) : (
        <div className="mt-2 flex flex-wrap items-center justify-center gap-x-6 gap-y-2">
          <svg width={190} height={190} viewBox={`0 0 ${S} ${S}`} role="img" aria-label="Atividade por hora do dia" onMouseLeave={() => setHover(null)}>
            <defs>
              <linearGradient id="clockTotal" x1="0" y1="1" x2="0" y2="0">
                <stop offset="0%" stopColor="#6366f1" />
                <stop offset="100%" stopColor="#22d3ee" />
              </linearGradient>
            </defs>
            <circle cx={c} cy={c} r={inner - 4} fill="none" stroke="var(--fw-border)" strokeDasharray="2 4" />
            <circle cx={c} cy={c} r={outer + 6} fill="none" stroke="var(--fw-border)" strokeDasharray="2 6" />
            {hours.map((h) => {
              const len = (h.total / max) * (outer - inner);
              const [x1, y1] = pos(h.hour, inner);
              const [x2, y2] = pos(h.hour, inner + Math.max(len, h.total > 0 ? 3 : 0));
              const bl = h.total > 0 ? (h.blocked / h.total) * len : 0;
              const [x3, y3] = pos(h.hour, inner + Math.max(bl, h.blocked > 0 ? 3 : 0));
              return (
                <g key={h.hour} onMouseEnter={() => setHover(h.hour)} style={{ cursor: 'default' }}>
                  <line x1={x1} y1={y1} x2={x2} y2={y2} stroke="url(#clockTotal)" strokeWidth={7} strokeLinecap="round" opacity={hover === null || hover === h.hour ? 1 : 0.45} style={{ filter: h.hour === peak.hour && sum > 0 ? 'drop-shadow(0 0 5px #22d3ee)' : undefined, transition: 'opacity 150ms' }} />
                  {h.blocked > 0 && <line x1={x1} y1={y1} x2={x3} y2={y3} stroke="#f87171" strokeWidth={7} strokeLinecap="round" />}
                  <line x1={x1} y1={y1} x2={pos(h.hour, outer + 8)[0]} y2={pos(h.hour, outer + 8)[1]} stroke="transparent" strokeWidth={12} />
                </g>
              );
            })}
            {[0, 6, 12, 18].map((h) => {
              const [x, y] = pos(h - 0.5, outer + 20);
              return (
                <text key={h} x={x} y={y} textAnchor="middle" dominantBaseline="central" fontSize={10} fill="var(--fw-text-faint)">
                  {String(h).padStart(2, '0')}h
                </text>
              );
            })}
            <text x={c} y={c - 6} textAnchor="middle" fontSize={20} fontWeight={700} fill="var(--fw-heading)">
              {sum > 0 ? `${String(shown.hour).padStart(2, '0')}h` : '—'}
            </text>
            <text x={c} y={c + 12} textAnchor="middle" fontSize={10} fill="var(--fw-text-muted)">
              {sum > 0 ? fmt(shown.total) : data ? 'sem dados' : 'carregando…'}
            </text>
          </svg>
          <div className="min-w-48 flex-1 space-y-1 text-xs text-[var(--fw-text-body)]">
            {sum > 0 ? (
              <>
                <p>
                  Pico às <strong>{String(peak.hour).padStart(2, '0')}h</strong> com {fmt(peak.total)} {unit} ({Math.round((peak.total / sum) * 100)}% do total).
                </p>
                <p>
                  Hora mais calma: <strong>{String(quiet.hour).padStart(2, '0')}h</strong> ({fmt(quiet.total)}).
                </p>
                {hours.some((h) => h.blocked > 0) && (
                  <p>
                    Mais bloqueios às <strong>{String(hours.reduce((a, b) => (b.blocked > a.blocked ? b : a)).hour).padStart(2, '0')}h</strong>.
                  </p>
                )}
                <p className="flex items-center gap-3 pt-1 text-[11px] text-[var(--fw-text-subtle)]">
                  <span className="inline-flex items-center gap-1"><i className="w-2 h-2 rounded-full" style={{ background: '#22d3ee' }} />volume</span>
                  <span className="inline-flex items-center gap-1"><i className="w-2 h-2 rounded-full" style={{ background: '#f87171' }} />bloqueadas</span>
                </p>
              </>
            ) : (
              <p className="text-[var(--fw-text-muted)]">{data ? 'Sem eventos no período selecionado.' : 'Carregando a atividade por hora…'}</p>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
