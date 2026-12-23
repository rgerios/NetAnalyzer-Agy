import { useEffect, useMemo, useRef, useState } from 'react';
import type { BehaviorCountry, BehaviorFlow } from '../types.ts';
import { MiniTrend } from './BehaviorExtras.tsx';
import { MAP_H, MAP_W, countryName, flagEmoji, getWorldGeo } from '../utils/worldGeo.ts';

export type MapMode = 'realtime' | 'static';

/** Lote de conexões REAIS novas (cada item é uma conexão do log), reproduzidas na ordem em que ocorreram. */
export interface FlowBatch {
  id: number;
  flows: BehaviorFlow[];
  sampleEvery: number;
}

interface WorldMapProps {
  countries: BehaviorCountry[];
  originCode: string;
  mode: MapMode;
  selected: string | null;
  onSelect: (code: string | null) => void;
  batch: FlowBatch | null;
  /** Janela (ms) em que um lote é reproduzido: igual ao intervalo de atualização. */
  replayMs: number;
  /** Série recente de conexões por país (tooltip) e total do período (participação). */
  trend?: Map<string, number[]>;
  totalConnections?: number;
  /** Realça só os países com IPs em listas de ameaça. */
  threatLayer?: boolean;
  /** Ocupa toda a altura do contêiner (Modo TV). */
  fill?: boolean;
}

const SVG_NS = 'http://www.w3.org/2000/svg';
const MAX_ARCS = 14;
const MAX_LIVE_PARTICLES = 180;
const reducedMotion = () =>
  typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

const fmt = (n: number) => n.toLocaleString('pt-BR');
const heatT = (conn: number, max: number) => (max > 0 ? Math.log1p(conn) / Math.log1p(max) : 0);

/** Cores com significado: ciano = liberada, âmbar = bloqueada, vermelho-rosa = ameaça. */
const COLOR = { ok: '#22d3ee', blocked: '#fbbf24', threat: '#f43f5e' } as const;
const LAND = '#15253a';
const LAND_STROKE = '#2a3f58';

/** Calor do volume: azul-marinho → azul → ciano → quase branco. */
const HEAT_STOPS: Array<[number, [number, number, number]]> = [
  [0, [30, 58, 95]],
  [0.4, [37, 99, 235]],
  [0.75, [34, 211, 238]],
  [1, [224, 242, 254]],
];
function heatColor(t: number): string {
  const x = Math.max(0, Math.min(1, t));
  for (let i = 1; i < HEAT_STOPS.length; i += 1) {
    const [p1, c1] = HEAT_STOPS[i];
    if (x <= p1) {
      const [p0, c0] = HEAT_STOPS[i - 1];
      const k = (x - p0) / (p1 - p0 || 1);
      return `rgb(${c0.map((v, j) => Math.round(v + (c1[j] - v) * k)).join(',')})`;
    }
  }
  return `rgb(${HEAT_STOPS[HEAT_STOPS.length - 1][1].join(',')})`;
}
const HEAT_CSS = `linear-gradient(90deg, ${HEAT_STOPS.map(([p, c]) => `rgb(${c.join(',')}) ${p * 100}%`).join(', ')})`;

interface Pending {
  at: number;
  code: string;
  blocked: boolean;
  threat: boolean;
}

interface Live {
  el: SVGCircleElement;
  ring: SVGCircleElement | null;
  tail: SVGCircleElement[];
  path: SVGPathElement;
  start: number;
  dur: number;
  blocked: boolean;
  threat: boolean;
  len: number;
  done: boolean;
}

export function WorldMap({ countries, originCode, mode, selected, onSelect, batch, replayMs, trend, totalConnections = 0, threatLayer = false, fill = false }: WorldMapProps) {
  const geo = useMemo(() => getWorldGeo(), []);
  const [hover, setHover] = useState<{ code: string; x: number; y: number } | null>(null);
  const still = useMemo(() => reducedMotion(), []);

  const particlesRef = useRef<SVGGElement | null>(null);
  const arcEls = useRef(new Map<string, SVGPathElement>());
  const pending = useRef<Pending[]>([]);
  const live = useRef<Live[]>([]);
  const pulses = useRef<Array<{ ring: SVGCircleElement; start: number; color: string }>>([]);
  const originRef = useRef<{ code: string; xy: readonly [number, number] | null }>({ code: '', xy: null });
  const lastBatch = useRef<number>(-1);

  const byCode = useMemo(() => new Map(countries.map((c) => [c.code, c])), [countries]);
  const dByCode = useMemo(() => new Map(geo.countries.map((c) => [c.code, c.d])), [geo]);
  const max = countries.reduce((m, c) => Math.max(m, c.connections), 0);

  const origin = geo.byCode.get(originCode);
  const originXY = origin ? geo.project(origin.centroid[0], origin.centroid[1]) : null;
  originRef.current = { code: originCode, xy: originXY };

  // Arcos: os países mais acessados no período + qualquer país que apareça no lote em reprodução
  const arcCodes = useMemo(() => {
    const set = new Set(countries.filter((c) => c.code !== originCode).slice(0, MAX_ARCS).map((c) => c.code));
    for (const f of batch?.flows ?? []) if (f.country !== originCode) set.add(f.country);
    return [...set];
  }, [countries, originCode, batch]);

  const arcs = useMemo(() => {
    if (!originXY) return [];
    const topMax = countries.filter((c) => c.code !== originCode).reduce((m, c) => Math.max(m, c.connections), 0);
    return arcCodes
      .map((code) => {
        const g = geo.byCode.get(code);
        if (!g) return null;
        const [x2, y2] = geo.project(g.centroid[0], g.centroid[1]);
        const [x1, y1] = originXY;
        const dist = Math.hypot(x2 - x1, y2 - y1);
        const cx = (x1 + x2) / 2;
        const cy = (y1 + y2) / 2 - Math.min(180, dist * 0.32);
        const c = byCode.get(code);
        const share = c && topMax > 0 ? c.connections / topMax : 0.05;
        const color = c && c.threatIps > 0 ? COLOR.threat : c && c.connections > 0 && c.blocked / c.connections > 0.3 ? COLOR.blocked : COLOR.ok;
        return { code, x1, y1, x2, y2, d: `M${x1.toFixed(1)} ${y1.toFixed(1)} Q${cx.toFixed(1)} ${cy.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`, color, width: 0.6 + share * 2.2 };
      })
      .filter((a): a is NonNullable<typeof a> => a !== null);
  }, [arcCodes, byCode, countries, geo, originCode, originXY]);

  // Novo lote de conexões reais: agenda cada uma no instante proporcional ao horário em que ocorreu
  useEffect(() => {
    if (mode !== 'realtime' || still || !batch || batch.id === lastBatch.current) return;
    lastBatch.current = batch.id;
    // Conexões do próprio país (ex.: bloqueios do WAF vindos do Brasil) não têm arco: viram um pulso na origem
    const flows = batch.flows;
    if (flows.length === 0) return;
    const times = flows.map((f) => Date.parse(f.at));
    const first = Math.min(...times);
    const span = Math.max(1, Math.max(...times) - first);
    const now = performance.now();
    const window = Math.max(1500, replayMs - 800);
    flows.forEach((f, i) => {
      const offset = span <= 1 ? (i / flows.length) * window : ((times[i] - first) / span) * window;
      pending.current.push({ at: now + offset, code: f.country, blocked: f.blocked, threat: f.threat });
    });
    if (pending.current.length > 2000) pending.current.splice(0, pending.current.length - 2000);
  }, [batch, mode, still, originCode, replayMs]);

  // Laço de animação: cada partícula é UMA conexão real
  useEffect(() => {
    const layer = particlesRef.current;
    if (mode !== 'realtime' || still || !layer) {
      pending.current = [];
      live.current = [];
      if (layer) layer.replaceChildren();
      return;
    }
    let raf = 0;
    const circle = (r: number, fill: string, opacity = 1) => {
      const el = document.createElementNS(SVG_NS, 'circle');
      el.setAttribute('r', String(r));
      el.setAttribute('fill', fill);
      el.setAttribute('opacity', String(opacity));
      layer.appendChild(el);
      return el;
    };
    const tick = (t: number) => {
      raf = requestAnimationFrame(tick);
      // nascimento
      const due: Pending[] = [];
      const rest: Pending[] = [];
      for (const p of pending.current) (p.at <= t ? due : rest).push(p);
      pending.current = rest;
      for (const p of due) {
        const home = originRef.current;
        if (p.code === home.code) {
          // pulso local: só bloqueios e ameaças (as liberadas domésticas poluiriam o mapa)
          if ((p.blocked || p.threat) && home.xy && pulses.current.length < 60) {
            const color = p.threat ? COLOR.threat : COLOR.blocked;
            const ring = circle(2, 'none');
            ring.setAttribute('stroke', color);
            ring.setAttribute('stroke-width', '1.4');
            const a = Math.random() * Math.PI * 2;
            const d = 4 + Math.random() * 14;
            ring.setAttribute('cx', (home.xy[0] + Math.cos(a) * d).toFixed(1));
            ring.setAttribute('cy', (home.xy[1] + Math.sin(a) * d).toFixed(1));
            pulses.current.push({ ring, start: t, color });
          }
          continue;
        }
        const path = arcEls.current.get(p.code);
        if (!path || live.current.length >= MAX_LIVE_PARTICLES) continue;
        const len = path.getTotalLength();
        const color = p.threat ? COLOR.threat : p.blocked ? COLOR.blocked : COLOR.ok;
        const head = p.threat ? 3.6 : p.blocked ? 2.6 : 2.2;
        // cauda: três pontos que ficam para trás e se apagam
        const tail = [0.78, 0.58, 0.38].map((k, i) => circle(head * k, color, 0.5 - i * 0.14));
        live.current.push({
          tail,
          el: circle(head, color),
          ring: null,
          path,
          start: t,
          dur: Math.min(3200, 1300 + len * 2.4),
          blocked: p.blocked,
          threat: p.threat,
          len,
          done: false,
        });
      }
      // movimento
      const keep: Live[] = [];
      for (const l of live.current) {
        const p = (t - l.start) / l.dur;
        // bloqueada: morre a ~35% do caminho (o destino nunca é alcançado); permitida: chega ao fim
        const stopAt = l.blocked ? 0.35 : 1;
        const pos = Math.min(p, stopAt);
        const pt = l.path.getPointAtLength(l.len * pos);
        l.el.setAttribute('cx', pt.x.toFixed(1));
        l.el.setAttribute('cy', pt.y.toFixed(1));
        l.tail.forEach((tc, i) => {
          const tp = l.path.getPointAtLength(l.len * Math.max(0, pos - (i + 1) * 0.022));
          tc.setAttribute('cx', tp.x.toFixed(1));
          tc.setAttribute('cy', tp.y.toFixed(1));
          if (p >= stopAt) tc.setAttribute('opacity', '0');
        });
        if (p >= stopAt) {
          if (!l.ring) {
            l.ring = circle(2, 'none');
            l.ring.setAttribute('stroke', l.blocked ? COLOR.blocked : l.threat ? COLOR.threat : COLOR.ok);
            l.ring.setAttribute('stroke-width', '1.4');
            l.ring.setAttribute('cx', pt.x.toFixed(1));
            l.ring.setAttribute('cy', pt.y.toFixed(1));
            l.el.setAttribute('opacity', l.blocked ? '0' : '0.9');
          }
          const q = Math.min(1, (p - stopAt) / 0.35);
          l.ring.setAttribute('r', String(2 + q * (l.threat ? 18 : 12)));
          l.ring.setAttribute('opacity', String(1 - q));
          if (q >= 1) {
            l.el.remove();
            l.ring.remove();
            l.tail.forEach((tc) => tc.remove());
            continue;
          }
        }
        keep.push(l);
      }
      live.current = keep;
      pulses.current = pulses.current.filter((pl) => {
        const q = (t - pl.start) / 1400;
        if (q >= 1) {
          pl.ring.remove();
          return false;
        }
        pl.ring.setAttribute('r', String(2 + q * 14));
        pl.ring.setAttribute('opacity', String(1 - q));
        return true;
      });
    };
    raf = requestAnimationFrame(tick);
    return () => {
      cancelAnimationFrame(raf);
      pending.current = [];
      live.current = [];
      pulses.current = [];
      layer.replaceChildren();
    };
  }, [mode, still]);

  const hovered = hover ? byCode.get(hover.code) : null;

  return (
    <div className={`relative overflow-hidden rounded-md border border-white/5 ${fill ? 'h-full' : ''}`} style={{ background: 'radial-gradient(120% 90% at 50% 40%, #0f1d33 0%, #091322 70%, #060d18 100%)' }}>
      <svg viewBox={`0 0 ${MAP_W} ${MAP_H}`} className={`w-full block ${fill ? 'h-full' : 'h-auto'}`} role="img" aria-label="Mapa mundi de tráfego por país">
        <defs>
          <radialGradient id="bhv-ocean" cx="50%" cy="45%" r="70%">
            <stop offset="0%" stopColor="rgba(34,211,238,0.10)" />
            <stop offset="100%" stopColor="rgba(34,211,238,0)" />
          </radialGradient>
          <filter id="bhv-glow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="2" result="b" />
            <feMerge>
              <feMergeNode in="b" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          {arcs.map((a) => (
            <linearGradient key={a.code} id={`bhv-arc-${a.code}`} gradientUnits="userSpaceOnUse" x1={a.x1} y1={a.y1} x2={a.x2} y2={a.y2}>
              <stop offset="0%" stopColor={a.color} stopOpacity={0.1} />
              <stop offset="100%" stopColor={a.color} stopOpacity={0.85} />
            </linearGradient>
          ))}
        </defs>
        <path d={geo.sphere} fill="url(#bhv-ocean)" stroke="#1e3350" strokeWidth={0.8} />

        <g>
          {geo.countries.map((c) => {
            const data = byCode.get(c.code);
            const t = data ? heatT(data.connections, max) : 0;
            const isSel = selected === c.code;
            let fill = LAND;
            let fillOpacity = 1;
            if (data) {
              fill = heatColor(t);
              fillOpacity = mode === 'static' ? 0.6 + t * 0.4 : 0.4 + t * 0.55;
            }
            if (threatLayer && data && c.code !== originCode) {
              if (data.threatIps > 0) {
                fill = COLOR.threat;
                fillOpacity = 0.4 + Math.min(0.5, data.threatIps * 0.12);
              } else {
                fill = LAND;
                fillOpacity = 1;
              }
            }
            if (c.code === originCode) {
              fill = '#3b82f6';
              fillOpacity = 0.7;
            }
            return (
              <path
                key={c.code}
                d={c.d}
                fill={fill}
                fillOpacity={fillOpacity}
                stroke={isSel ? '#f8fafc' : LAND_STROKE}
                strokeWidth={isSel ? 1.6 : 0.5}
                className={data ? 'cursor-pointer' : undefined}
                onPointerMove={(e) => {
                  const box = e.currentTarget.ownerSVGElement?.getBoundingClientRect();
                  if (data && box) setHover({ code: c.code, x: e.clientX - box.left, y: e.clientY - box.top });
                }}
                onPointerLeave={() => setHover(null)}
                onClick={() => data && onSelect(isSel ? null : c.code)}
              >
                <title>{c.name}</title>
              </path>
            );
          })}
        </g>

        {/* Brilho nos países de maior volume e halo vivo nos que têm IPs em lista de ameaça */}
        <g pointerEvents="none">
          {countries
            .filter((c) => c.code !== originCode && c.threatIps === 0)
            .slice(0, 5)
            .map((c) => (
              <path key={`g-${c.code}`} d={dByCode.get(c.code)} fill="none" stroke={COLOR.ok} strokeOpacity={0.55} strokeWidth={0.9} filter="url(#bhv-glow)" />
            ))}
          {countries
            .filter((c) => c.code !== originCode && c.threatIps > 0)
            .map((c) => (
              <path key={`t-${c.code}`} d={dByCode.get(c.code)} fill={COLOR.threat} fillOpacity={0.12} stroke="#fb7185" strokeWidth={1.3} filter="url(#bhv-glow)" className={still ? undefined : 'bhv-threat-halo'} />
            ))}
        </g>

        {/* Rotas: espessura = participação no período. Em tempo real, as partículas são conexões reais. */}
        <g pointerEvents="none" filter={mode === 'realtime' ? 'url(#bhv-glow)' : undefined}>
          {arcs.map((a) => (
            <path
              key={a.code}
              ref={(el) => {
                if (el) arcEls.current.set(a.code, el);
                else arcEls.current.delete(a.code);
              }}
              d={a.d}
              fill="none"
              stroke={`url(#bhv-arc-${a.code})`}
              strokeOpacity={mode === 'static' ? 0 : selected && selected !== a.code ? 0.15 : 1}
              strokeWidth={a.width + 0.4}
              strokeLinecap="round"
            />
          ))}
          <g ref={particlesRef} />
        </g>

        {/* Pontos vermelhos: onde estão os destinos (centro do país: a base é por país) */}
        <g pointerEvents="none">
          {countries
            .filter((c) => c.code !== originCode && (!threatLayer || c.threatIps > 0))
            .slice(0, mode === 'static' ? 60 : 24)
            .map((c) => {
              const g = geo.byCode.get(c.code);
              if (!g) return null;
              const [x, y] = geo.project(g.centroid[0], g.centroid[1]);
              const r = 2 + heatT(c.connections, max) * 4.5;
              return (
                <g key={c.code}>
                  {c.threatIps > 0 && !still && (
                    <circle cx={x} cy={y} r={r} fill="none" stroke={COLOR.threat} strokeWidth={1.2}>
                      <animate attributeName="r" values={`${r};${r + 9}`} dur="2.2s" repeatCount="indefinite" />
                      <animate attributeName="opacity" values="0.8;0" dur="2.2s" repeatCount="indefinite" />
                    </circle>
                  )}
                  <circle cx={x} cy={y} r={r} fill={c.threatIps > 0 ? COLOR.threat : '#e0f2fe'} stroke={c.threatIps > 0 ? '#fff' : COLOR.ok} strokeWidth={c.threatIps > 0 ? 0.9 : 1.2} opacity={0.95} />
                </g>
              );
            })}
        </g>

        {originXY && (
          <g pointerEvents="none">
            {!still && (
              <circle cx={originXY[0]} cy={originXY[1]} r={5} fill="none" stroke="#60a5fa" strokeWidth={1.2}>
                <animate attributeName="r" values="5;16" dur="2.6s" repeatCount="indefinite" />
                <animate attributeName="opacity" values="0.9;0" dur="2.6s" repeatCount="indefinite" />
              </circle>
            )}
            <circle cx={originXY[0]} cy={originXY[1]} r={5} fill="#3b82f6" stroke="#fff" strokeWidth={1.4} />
          </g>
        )}
      </svg>

      <div className="pointer-events-none absolute bottom-3 left-3 rounded-lg border border-white/10 bg-[#0a1220]/80 px-3 py-2 text-[10px] text-slate-300 backdrop-blur">
        <p className="mb-1 font-semibold uppercase tracking-[0.12em] text-slate-400">Volume de conexões</p>
        <div className="h-2 w-36 rounded-full" style={{ background: HEAT_CSS }} />
        <div className="mt-0.5 flex justify-between tabular-nums text-slate-400">
          <span>baixo</span>
          <span>{fmt(max)}</span>
        </div>
        <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-0.5">
          {[
            [COLOR.ok, 'liberada'],
            [COLOR.blocked, 'bloqueada'],
            [COLOR.threat, 'ameaça'],
          ].map(([c, label]) => (
            <span key={label} className="inline-flex items-center gap-1">
              <i className="inline-block h-2 w-2 rounded-full" style={{ background: c }} />
              {label}
            </span>
          ))}
        </div>
      </div>

      {hovered && hover && (
        <div
          role="tooltip"
          className="pointer-events-none absolute z-10 w-60 rounded-lg border border-[var(--fw-border-strong)] bg-white p-3 text-xs shadow-xl"
          style={{ left: hover.x + 14, top: hover.y + 14 }}
        >
          <p className="font-semibold text-[var(--fw-heading)]">
            {flagEmoji(hovered.code)} {countryName(hovered.code)}
          </p>
          <p className="mt-1 text-[var(--fw-text-muted)] tabular-nums">
            {fmt(hovered.connections)} conexões · {fmt(hovered.ips)} IPs
          </p>
          {totalConnections > 0 && (
            <div className="mt-1.5">
              <div className="h-1.5 rounded-full bg-[var(--fw-border)] overflow-hidden">
                <div className="h-full rounded-full" style={{ width: `${Math.max(2, (hovered.connections / totalConnections) * 100)}%`, background: 'linear-gradient(90deg,#3b82f6,#22d3ee)' }} />
              </div>
              <p className="mt-0.5 text-[10px] text-[var(--fw-text-subtle)] tabular-nums">{((hovered.connections / totalConnections) * 100).toFixed(1)}% do tráfego externo</p>
            </div>
          )}
          <p className="mt-1 tabular-nums text-amber-600">
            {hovered.connections > 0 ? Math.round((hovered.blocked / hovered.connections) * 100) : 0}% bloqueadas ({fmt(hovered.blocked)})
          </p>
          {(trend?.get(hovered.code)?.length ?? 0) > 1 && (
            <div className="mt-1">
              <MiniTrend values={trend?.get(hovered.code) ?? []} w={200} h={26} />
            </div>
          )}
          {hovered.threatIps > 0 && <p className="mt-1 font-semibold text-red-600">{fmt(hovered.threatIps)} IP(s) em lista de ameaça</p>}
          <p className="mt-1 text-[10px] text-[var(--fw-text-subtle)]">Clique para ver os detalhes</p>
        </div>
      )}
    </div>
  );
}
