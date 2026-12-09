import { useMemo, useState, type ReactNode } from 'react';
import { ArrowLeft, ChevronLeft, ChevronRight, Sparkles } from 'lucide-react';
import type { BehaviorIp, BehaviorReport } from '../types.ts';
import { countryName, flagEmoji } from '../utils/countryNames.ts';

// ---------------------------------------------------------------------------
// Peças compartilhadas: abas em pílula, gaveta flutuante, balão de hover, painel de perguntas
// ---------------------------------------------------------------------------

export const HUB_COLORS = ['#fb923c', '#f472b6', '#a78bfa', '#60a5fa', '#2dd4bf', '#a3e635', '#facc15', '#38bdf8', '#e879f9', '#34d399'];
const THREAT = '#f87171';
const fmt = (n: number) => n.toLocaleString('pt-BR');

export function PillTabs<T extends string>({ tabs, value, onChange, label }: { tabs: Array<{ id: T; label: string; icon?: ReactNode }>; value: T; onChange: (id: T) => void; label: string }) {
  return (
    <div role="tablist" aria-label={label} className="brain-pills inline-flex flex-wrap gap-1 rounded-full border border-[var(--fw-border)] bg-[var(--fw-surface-alt)]/70 p-1 backdrop-blur">
      {tabs.map((t) => {
        const active = t.id === value;
        return (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(t.id)}
            className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-semibold transition-all ${
              active ? 'bg-[var(--fw-accent)] text-white shadow-[0_0_14px_color-mix(in_srgb,var(--fw-accent)_55%,transparent)]' : 'text-[var(--fw-text-muted)] hover:text-[var(--fw-heading)]'
            }`}
          >
            {t.icon}
            {t.label}
          </button>
        );
      })}
    </div>
  );
}

/** Gaveta de vidro que flutua sobre a visualização (recolhível), como no painel lateral do vídeo. */
export function FloatingDrawer({ title, children, defaultOpen = false }: { title: string; children: ReactNode; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className={`brain-drawer absolute left-3 top-3 z-10 transition-all duration-300 ${open ? 'w-60' : 'w-9'}`}>
      <div className="rounded-xl border border-[var(--fw-border)] bg-[var(--fw-surface)]/80 shadow-lg backdrop-blur-md overflow-hidden">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          aria-expanded={open}
          className="flex w-full items-center justify-between gap-2 px-2.5 py-2 text-[11px] font-semibold uppercase tracking-wider text-[var(--fw-text-muted)] hover:text-[var(--fw-heading)]"
          title={open ? 'Recolher' : title}
        >
          {open && <span className="truncate">{title}</span>}
          {open ? <ChevronLeft size={14} /> : <ChevronRight size={14} />}
        </button>
        {open && <div className="max-h-[420px] overflow-y-auto px-2.5 pb-2.5 text-xs">{children}</div>}
      </div>
    </div>
  );
}

/** Linha com rótulo, percentual e barra fina (usada nas gavetas). */
export function SignalRow({ label, pct, color, hint }: { label: string; pct: number; color: string; hint?: string }) {
  const p = Math.max(0, Math.min(100, Math.round(pct)));
  return (
    <div className="py-1.5" title={hint}>
      <div className="flex items-center justify-between gap-2">
        <span className="truncate text-[var(--fw-text-muted)]">{label}</span>
        <span className="font-mono font-semibold tabular-nums" style={{ color }}>
          {p}%
        </span>
      </div>
      <div className="mt-1 h-1 rounded-full bg-[var(--fw-border)] overflow-hidden">
        <div className="h-full rounded-full transition-all duration-700" style={{ width: `${p}%`, background: color, boxShadow: `0 0 6px ${color}` }} />
      </div>
    </div>
  );
}

/** Balão ancorado num ponto do SVG (coordenadas do viewBox convertidas em %). */
function Balloon({ x, y, w, h, title, subtitle, color }: { x: number; y: number; w: number; h: number; title: string; subtitle?: string; color: string }) {
  const right = x / w > 0.62;
  return (
    <div
      className="brain-balloon pointer-events-none absolute z-20 max-w-[240px] rounded-lg border bg-[var(--fw-surface)]/90 px-2.5 py-1.5 text-[11px] shadow-xl backdrop-blur-md"
      style={{
        left: `${(x / w) * 100}%`,
        top: `${(y / h) * 100}%`,
        transform: `translate(${right ? 'calc(-100% - 14px)' : '14px'}, -50%)`,
        borderColor: color,
        boxShadow: `0 0 18px color-mix(in srgb, ${color} 35%, transparent)`,
      }}
    >
      <p className="font-semibold text-[var(--fw-heading)] break-all">{title}</p>
      {subtitle && <p className="text-[var(--fw-text-muted)]">{subtitle}</p>}
    </div>
  );
}

/** Perguntas prontas que levam ao Analista de IA com o contexto da aba. */
export function AskPanel({ title = 'Pergunte à IA', context, questions, onAsk }: { title?: string; context: string; questions: string[]; onAsk: (prompt: string) => void }) {
  const [text, setText] = useState('');
  const send = (q: string) => {
    if (!q.trim()) return;
    onAsk(`${q.trim()}\n\nContexto da tela:\n${context}`);
  };
  return (
    <div className="glass-card p-3 text-xs" style={{ ['--glow' as string]: '#a78bfa' }}>
      <p className="eyebrow inline-flex items-center gap-1.5">
        <Sparkles size={12} /> {title}
      </p>
      <form
        className="mt-2 flex gap-1.5"
        onSubmit={(e) => {
          e.preventDefault();
          send(text);
        }}
      >
        <input
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="O que você quer saber?"
          className="min-w-0 flex-1 rounded-md border border-[var(--fw-border)] bg-[var(--fw-surface)] px-2 py-1.5 text-xs"
        />
        <button type="submit" className="rounded-md bg-[var(--fw-accent)] px-2.5 text-white font-semibold disabled:opacity-40" disabled={!text.trim()}>
          Ir
        </button>
      </form>
      <p className="mt-3 text-[10px] font-semibold uppercase tracking-wider text-[var(--fw-text-subtle)]">Sugestões</p>
      <ul className="mt-1 space-y-1">
        {questions.map((q) => (
          <li key={q}>
            <button type="button" onClick={() => send(q)} className="w-full rounded-md border border-[var(--fw-border)] px-2 py-1.5 text-left text-[var(--fw-text-muted)] transition-colors hover:border-[var(--fw-accent)] hover:text-[var(--fw-heading)]">
              {q}
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Constelação: um "sol" por país com o leque dos IPs; clique faz o drill-down
// ---------------------------------------------------------------------------

interface ViewProps {
  report: BehaviorReport | null;
  selectedCountry: string | null;
  onSelectCountry: (code: string | null) => void;
  onInvestigate: (query: string) => void;
}

const CW = 1000;
const CH = 640;
const rad = (d: number) => (d * Math.PI) / 180;

interface Hub {
  code: string;
  color: string;
  x: number;
  y: number;
  angle: number;
  connections: number;
  ips: BehaviorIp[];
}

function useHubs(report: BehaviorReport | null, max: number): Hub[] {
  return useMemo(() => {
    if (!report) return [];
    const byCountry = new Map<string, BehaviorIp[]>();
    for (const ip of report.ips) {
      if (!ip.country) continue;
      const list = byCountry.get(ip.country) ?? [];
      list.push(ip);
      byCountry.set(ip.country, list);
    }
    const top = report.countries.filter((c) => byCountry.has(c.code)).slice(0, max);
    return top.map((c, i) => {
      const angle = -90 + (360 / top.length) * i;
      return {
        code: c.code,
        color: HUB_COLORS[i % HUB_COLORS.length],
        angle,
        x: CW / 2 + Math.cos(rad(angle)) * 300,
        y: CH / 2 + Math.sin(rad(angle)) * 205,
        connections: c.connections,
        ips: byCountry.get(c.code) ?? [],
      };
    });
  }, [report, max]);
}

export function ConstellationView({ report, selectedCountry, onSelectCountry, onInvestigate }: ViewProps) {
  const hubs = useHubs(report, 8);
  const [hover, setHover] = useState<{ x: number; y: number; title: string; subtitle?: string; color: string } | null>(null);
  const drill = hubs.find((h) => h.code === selectedCountry) ?? null;
  const total = report?.totals.connections ?? 0;
  const maxHub = Math.max(1, ...hubs.map((h) => h.connections));

  if (!report || hubs.length === 0) {
    return <p className="py-24 text-center text-xs text-[var(--fw-text-muted)]">Sem IPs localizados no período para montar a constelação.</p>;
  }

  return (
    <div className="relative" onMouseLeave={() => setHover(null)}>
      {drill && (
        <button type="button" onClick={() => {
            setHover(null);
            onSelectCountry(null);
          }} className="chip-pill absolute right-3 top-3 z-10 inline-flex items-center gap-1">
          <ArrowLeft size={12} /> Voltar à constelação
        </button>
      )}
      <svg viewBox={`0 0 ${CW} ${CH}`} className="w-full" role="group" aria-label={drill ? `IPs de ${countryName(drill.code)}` : 'Constelação de países e IPs'}>
        <defs>
          {hubs.map((h) => (
            <radialGradient key={h.code} id={`neb-${h.code}`}>
              <stop offset="0" stopColor={h.color} stopOpacity=".28" />
              <stop offset="1" stopColor={h.color} stopOpacity="0" />
            </radialGradient>
          ))}
        </defs>

        {!drill && (
          <g key="overview" className="brain-zoom-in">
            {hubs.map((h) => (
              <circle key={`n-${h.code}`} cx={h.x} cy={h.y} r={150} fill={`url(#neb-${h.code})`} />
            ))}
            <text x={CW / 2} y={CH / 2 - 6} textAnchor="middle" fontSize="12" letterSpacing="3" fontWeight={700} fill="var(--fw-text-muted)">
              TRÁFEGO EXTERNO
            </text>
            <text x={CW / 2} y={CH / 2 + 16} textAnchor="middle" fontSize="11" fill="var(--fw-text-subtle)" style={{ fontFamily: 'var(--font-mono)' }}>
              {fmt(total)} conexões · {fmt(report.totals.countries)} países
            </text>
            {hubs.map((h) => {
              const list = h.ips.slice(0, 26);
              const spread = Math.min(110, 18 + list.length * 5);
              return (
                <g key={h.code}>
                  <line x1={CW / 2} y1={CH / 2} x2={h.x} y2={h.y} stroke={h.color} strokeOpacity=".12" strokeDasharray="2 5" />
                  {list.map((ip, i) => {
                    const a = h.angle - spread / 2 + (list.length > 1 ? (spread * i) / (list.length - 1) : spread / 2);
                    const r = 62 + (i % 3) * 16;
                    const px = h.x + Math.cos(rad(a)) * r;
                    const py = h.y + Math.sin(rad(a)) * r;
                    const color = ip.threats.length ? THREAT : h.color;
                    return (
                      <g
                        key={ip.ip}
                        className="brain-pop cursor-pointer"
                        style={{ animationDelay: `${i * 18}ms` }}
                        onMouseEnter={() => setHover({ x: px, y: py, title: ip.ip, subtitle: `${fmt(ip.connections)} conexões${ip.asnOrg ? ` · ${ip.asnOrg}` : ''}`, color })}
                        onClick={() => onInvestigate(ip.ip)}
                      >
                        <line x1={h.x} y1={h.y} x2={px} y2={py} stroke={h.color} strokeOpacity=".35" strokeWidth=".8" />
                        <circle cx={px} cy={py} r={ip.threats.length ? 3.6 : 2.6} fill={color} style={{ filter: `drop-shadow(0 0 3px ${color})` }} />
                      </g>
                    );
                  })}
                  <g
                    className="cursor-pointer"
                    onMouseEnter={() => setHover({ x: h.x, y: h.y, title: `${flagEmoji(h.code)} ${countryName(h.code)}`, subtitle: `${fmt(h.connections)} conexões · clique para abrir`, color: h.color })}
                    onClick={() => {
                      setHover(null);
                      onSelectCountry(h.code);
                    }}
                  >
                    <circle cx={h.x} cy={h.y} r={8 + 10 * Math.sqrt(h.connections / maxHub)} fill="var(--fw-surface)" stroke={h.color} strokeWidth="2.5" style={{ filter: `drop-shadow(0 0 8px ${h.color})` }} />
                    <circle cx={h.x} cy={h.y} r={3} fill={h.color} />
                    <text x={h.x} y={h.y + 34} textAnchor="middle" fontSize="12" letterSpacing="2" fontWeight={700} fill={h.color}>
                      {countryName(h.code).toUpperCase()}
                    </text>
                    <text x={h.x} y={h.y + 48} textAnchor="middle" fontSize="10" fill="var(--fw-text-subtle)">
                      {fmt(h.ips.length)} IPs · {fmt(h.connections)}
                    </text>
                  </g>
                </g>
              );
            })}
          </g>
        )}

        {drill && (
          <g key={`drill-${drill.code}`} className="brain-zoom-in">
            <circle cx={CW / 2} cy={CH - 70} r={340} fill={`url(#neb-${drill.code})`} />
            <text x={CW / 2} y={250} textAnchor="middle" fontSize={countryName(drill.code).length > 12 ? 92 : 132} fontWeight={800} letterSpacing="6" fill="var(--fw-heading)" opacity=".07" className="brain-title">
              {countryName(drill.code).toUpperCase()}
            </text>
            {(() => {
              const list = drill.ips.slice(0, 40);
              const hx = CW / 2;
              const hy = CH - 70;
              return list.map((ip, i) => {
                const inner = list.length > 22 && i % 2 === 1;
                const n = list.length;
                const a = 192 + (156 * i) / Math.max(1, n - 1);
                const r = inner ? 280 : 380;
                const px = hx + Math.cos(rad(a)) * r * 0.98;
                const py = hy + Math.sin(rad(a)) * r;
                const left = Math.cos(rad(a)) < 0;
                const color = ip.threats.length ? THREAT : drill.color;
                return (
                  <g
                    key={ip.ip}
                    className="brain-pop cursor-pointer"
                    style={{ animationDelay: `${i * 22}ms` }}
                    onMouseEnter={() => setHover({ x: px, y: py, title: ip.ip, subtitle: `${fmt(ip.connections)} conexões · ${fmt(ip.blocked)} bloqueadas${ip.threats.length ? ` · ${ip.threats.join(', ')}` : ''}`, color })}
                    onClick={() => onInvestigate(ip.ip)}
                  >
                    <line x1={hx} y1={hy} x2={px} y2={py} stroke={drill.color} strokeOpacity=".32" strokeWidth=".9" />
                    <circle cx={px} cy={py} r={ip.threats.length ? 5 : 3.8} fill="var(--fw-surface)" stroke={color} strokeWidth="1.6" style={{ filter: `drop-shadow(0 0 4px ${color})` }} />
                    {!inner && (
                      <text x={px + (left ? -9 : 9)} y={py} textAnchor={left ? 'end' : 'start'} dominantBaseline="central" fontSize="10" fill="var(--fw-text-muted)" style={{ fontFamily: 'var(--font-mono)' }}>
                        {ip.ip} · {fmt(ip.connections)}
                      </text>
                    )}
                  </g>
                );
              });
            })()}
            <circle cx={CW / 2} cy={CH - 70} r={14} fill="var(--fw-surface)" stroke={drill.color} strokeWidth="3" style={{ filter: `drop-shadow(0 0 10px ${drill.color})` }} />
            <circle cx={CW / 2} cy={CH - 70} r={4} fill={drill.color} />
            <text x={CW / 2} y={CH - 36} textAnchor="middle" fontSize="13" letterSpacing="3" fontWeight={700} fill={drill.color}>
              {flagEmoji(drill.code)} {countryName(drill.code).toUpperCase()}
            </text>
            <text x={CW / 2} y={CH - 20} textAnchor="middle" fontSize="10" fill="var(--fw-text-subtle)">
              {fmt(drill.ips.length)} IPs · {fmt(drill.connections)} conexões · clique num IP para investigar
            </text>
          </g>
        )}
      </svg>
      {hover && <Balloon x={hover.x} y={hover.y} w={CW} h={CH} title={hover.title} subtitle={hover.subtitle} color={hover.color} />}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Força: grafo origem interna → IP público → país (simulação de forças local)
// ---------------------------------------------------------------------------

interface GNode {
  id: string;
  kind: 'country' | 'ip' | 'src';
  label: string;
  color: string;
  r: number;
  x: number;
  y: number;
  vx: number;
  vy: number;
  data?: BehaviorIp;
  weight: number;
}

function buildGraph(report: BehaviorReport, hubs: Hub[]) {
  const nodes = new Map<string, GNode>();
  const links: Array<{ a: string; b: string; color: string }> = [];
  const colorOf = new Map(hubs.map((h) => [h.code, h.color]));
  // Semente determinística, para o grafo não "pular" a cada atualização
  let seed = 7;
  const rnd = () => {
    seed = (seed * 16807) % 2147483647;
    return seed / 2147483647;
  };
  for (const h of hubs) {
    nodes.set(`c:${h.code}`, { id: `c:${h.code}`, kind: 'country', label: countryName(h.code), color: h.color, r: 9, x: h.x, y: h.y, vx: 0, vy: 0, weight: h.connections });
  }
  const ips = report.ips.filter((i) => i.country && colorOf.has(i.country)).slice(0, 90);
  for (const ip of ips) {
    const color = ip.threats.length ? THREAT : colorOf.get(ip.country!)!;
    const hub = nodes.get(`c:${ip.country}`)!;
    nodes.set(`i:${ip.ip}`, { id: `i:${ip.ip}`, kind: 'ip', label: ip.ip, color, r: ip.threats.length ? 4.5 : 3.4, x: hub.x + (rnd() - 0.5) * 80, y: hub.y + (rnd() - 0.5) * 80, vx: 0, vy: 0, data: ip, weight: ip.connections });
    links.push({ a: `i:${ip.ip}`, b: `c:${ip.country}`, color: colorOf.get(ip.country!)! });
    for (const s of ip.topSources.slice(0, 3)) {
      const id = `s:${s.ip}`;
      if (!nodes.has(id)) {
        if ([...nodes.values()].filter((n) => n.kind === 'src').length >= 45) continue;
        nodes.set(id, { id, kind: 'src', label: s.ip, color: '#e2e8f0', r: 3, x: CW / 2 + (rnd() - 0.5) * 200, y: CH / 2 + (rnd() - 0.5) * 200, vx: 0, vy: 0, weight: s.count });
      } else nodes.get(id)!.weight += s.count;
      links.push({ a: id, b: `i:${ip.ip}`, color: '#94a3b8' });
    }
  }
  // Simulação simples: repulsão entre todos, molas nos links, leve gravidade ao centro
  const list = [...nodes.values()];
  for (let step = 0; step < 260; step++) {
    const alpha = 1 - step / 260;
    for (let i = 0; i < list.length; i++) {
      const a = list[i];
      for (let j = i + 1; j < list.length; j++) {
        const b = list[j];
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 1) {
          dx = rnd() - 0.5;
          dy = rnd() - 0.5;
          d2 = 1;
        }
        const f = (a.kind === 'country' && b.kind === 'country' ? 1400 : 90) / d2;
        a.vx += dx * f * alpha;
        a.vy += dy * f * alpha;
        b.vx -= dx * f * alpha;
        b.vy -= dy * f * alpha;
      }
    }
    for (const l of links) {
      const a = nodes.get(l.a)!;
      const b = nodes.get(l.b)!;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const d = Math.sqrt(dx * dx + dy * dy) || 1;
      const target = a.kind === 'src' ? 60 : 34;
      const f = ((d - target) / d) * 0.12 * alpha;
      a.vx += dx * f;
      a.vy += dy * f;
      b.vx -= dx * f;
      b.vy -= dy * f;
    }
    for (const n of list) {
      n.vx += (CW / 2 - n.x) * 0.012 * alpha;
      n.vy += (CH / 2 - n.y) * 0.018 * alpha;
      n.vx *= 0.6;
      n.vy *= 0.6;
      n.x = Math.max(60, Math.min(CW - 60, n.x + n.vx));
      n.y = Math.max(40, Math.min(CH - 40, n.y + n.vy));
    }
  }
  return { nodes, links };
}

export function ForceView({ report, selectedCountry, onSelectCountry, onInvestigate }: ViewProps) {
  const hubs = useHubs(report, 8);
  const graph = useMemo(() => (report ? buildGraph(report, hubs) : null), [report, hubs]);
  const [hover, setHover] = useState<GNode | null>(null);

  const neighbors = useMemo(() => {
    const set = new Set<string>();
    const focus = hover?.id ?? (selectedCountry ? `c:${selectedCountry}` : null);
    if (!graph || !focus) return null;
    set.add(focus);
    for (const l of graph.links) {
      if (l.a === focus) set.add(l.b);
      if (l.b === focus) set.add(l.a);
    }
    // de um país, inclui também as origens dos seus IPs
    if (focus.startsWith('c:')) {
      for (const l of graph.links) if (set.has(l.b) && l.a.startsWith('s:')) set.add(l.a);
    }
    return set;
  }, [graph, hover, selectedCountry]);

  if (!graph || graph.nodes.size === 0) {
    return <p className="py-24 text-center text-xs text-[var(--fw-text-muted)]">Sem dados suficientes para o grafo de forças.</p>;
  }
  const on = (id: string) => !neighbors || neighbors.has(id);
  const srcCount = [...graph.nodes.values()].filter((n) => n.kind === 'src').length;

  return (
    <div className="relative" onMouseLeave={() => setHover(null)}>
      <svg viewBox={`0 0 ${CW} ${CH}`} className="w-full" role="group" aria-label="Grafo de forças: origens internas, IPs públicos e países">
        <defs>
          {hubs.map((h) => (
            <radialGradient key={h.code} id={`fneb-${h.code}`}>
              <stop offset="0" stopColor={h.color} stopOpacity=".22" />
              <stop offset="1" stopColor={h.color} stopOpacity="0" />
            </radialGradient>
          ))}
        </defs>
        {[...graph.nodes.values()]
          .filter((n) => n.kind === 'country')
          .map((n) => (
            <circle key={`neb-${n.id}`} cx={n.x} cy={n.y} r={120} fill={`url(#fneb-${n.id.slice(2)})`} />
          ))}
        <g className="brain-zoom-in">
          {graph.links.map((l, i) => {
            const a = graph.nodes.get(l.a)!;
            const b = graph.nodes.get(l.b)!;
            const lit = on(l.a) && on(l.b);
            return <line key={i} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={l.color} strokeWidth={lit && neighbors ? 1.3 : 0.7} strokeOpacity={lit ? (neighbors ? 0.8 : 0.32) : 0.05} style={{ transition: 'stroke-opacity 200ms' }} />;
          })}
          {[...graph.nodes.values()].map((n) => (
            <g
              key={n.id}
              className="cursor-pointer"
              style={{ opacity: on(n.id) ? 1 : 0.15, transition: 'opacity 200ms' }}
              onMouseEnter={() => setHover(n)}
              onClick={() => (n.kind === 'country' ? onSelectCountry(selectedCountry === n.id.slice(2) ? null : n.id.slice(2)) : onInvestigate(n.label))}
            >
              <circle cx={n.x} cy={n.y} r={n.r + (hover?.id === n.id ? 2 : 0)} fill={n.kind === 'country' ? 'var(--fw-surface)' : n.color} stroke={n.color} strokeWidth={n.kind === 'country' ? 2.5 : 0} style={{ filter: `drop-shadow(0 0 ${n.kind === 'country' ? 8 : 3}px ${n.color})` }} />
              {n.kind === 'country' && (
                <>
                  <text x={n.x} y={n.y - 18} textAnchor="middle" fontSize="11" letterSpacing="2" fontWeight={700} fill={n.color}>
                    {n.label.toUpperCase()}
                  </text>
                  <text x={n.x} y={n.y + 22} textAnchor="middle" fontSize="9" fill="var(--fw-text-subtle)">
                    {fmt(n.weight)} conexões
                  </text>
                </>
              )}
            </g>
          ))}
        </g>
      </svg>
      <div className="pointer-events-none absolute bottom-2 right-3 flex gap-3 text-[10px] text-[var(--fw-text-subtle)]">
        <span>
          <span className="inline-block h-2 w-2 rounded-full bg-slate-200 align-middle" /> origem interna ({srcCount})
        </span>
        <span>
          <span className="inline-block h-2 w-2 rounded-full bg-sky-400 align-middle" /> IP público
        </span>
        <span>
          <span className="inline-block h-2 w-2 rounded-full bg-red-400 align-middle" /> em lista de ameaça
        </span>
      </div>
      {hover && (
        <Balloon
          x={hover.x}
          y={hover.y}
          w={CW}
          h={CH}
          color={hover.color}
          title={hover.kind === 'country' ? `${flagEmoji(hover.id.slice(2))} ${hover.label}` : hover.label}
          subtitle={
            hover.kind === 'country'
              ? `${fmt(hover.weight)} conexões · clique para destacar`
              : hover.kind === 'src'
                ? `origem interna · ${fmt(hover.weight)} conexões · clique para investigar`
                : `${fmt(hover.weight)} conexões${hover.data?.asnOrg ? ` · ${hover.data.asnOrg}` : ''}${hover.data?.threats.length ? ` · ${hover.data.threats.join(', ')}` : ''}`
          }
        />
      )}
    </div>
  );
}
