import { useMemo, useState } from 'react';
import type { BehaviorReport } from '../types.ts';
import { countryName, flagEmoji } from '../utils/countryNames.ts';
import { formatBytes } from '../../shared/destinations.ts';
import { trafficExposure } from '../utils/behaviorSignals.ts';

type SectorId = 'countries' | 'ports' | 'ips';

interface DiscItem {
  sector: SectorId;
  key: string;
  label: string;
  title: string;
  value: number;
  blocked: number;
  bytes: number;
  threat: boolean;
  country: string | null;
  extra: string;
}

const SECTORS: Array<{ id: SectorId; label: string; color: string; start: number }> = [
  { id: 'countries', label: 'Países', color: '#fb923c', start: -90 },
  { id: 'ports', label: 'Portas', color: '#2dd4bf', start: 30 },
  { id: 'ips', label: 'IPs', color: '#a78bfa', start: 150 },
];
const SPAN = 116; // graus por setor (o resto é respiro entre eles)
const RINGS = 12;
const R_IN = 78;
const R_OUT = 214;
const CX = 350;
const CY = 350;
const fmt = (n: number) => n.toLocaleString('pt-BR');
const rad = (deg: number) => (deg * Math.PI) / 180;
const pt = (r: number, deg: number) => [CX + r * Math.cos(rad(deg)), CY + r * Math.sin(rad(deg))] as const;

function arcPath(r: number, a0: number, a1: number): string {
  const [x0, y0] = pt(r, a0);
  const [x1, y1] = pt(r, a1);
  return `M${x0.toFixed(2)} ${y0.toFixed(2)} A${r} ${r} 0 ${a1 - a0 > 180 ? 1 : 0} 1 ${x1.toFixed(2)} ${y1.toFixed(2)}`;
}

function hexPath(cx: number, cy: number, r: number): string {
  return Array.from({ length: 6 }, (_, i) => {
    const a = rad(60 * i - 30);
    return `${i ? 'L' : 'M'}${(cx + r * Math.cos(a)).toFixed(1)} ${(cy + r * Math.sin(a)).toFixed(1)}`;
  }).join('') + 'Z';
}

interface TrafficDiscProps {
  report: BehaviorReport | null;
  /** País atualmente selecionado (cruza com os IPs do disco). */
  selectedCountry: string | null;
  /** Porta de destino atualmente filtrada. */
  selectedPort: string;
  onSelectCountry: (code: string | null) => void;
  onSelectPort: (port: string) => void;
  onInvestigate: (query: string) => void;
}

/**
 * Disco de tráfego: três setores (países, portas, IPs). Cada item é um anel; o comprimento do arco
 * é o volume relativo e a parte vermelha são as conexões bloqueadas. Tudo é clicável e cruza com os
 * filtros da tela (país selecionado, filtro de porta).
 */
export function TrafficDisc({ report, selectedCountry, selectedPort, onSelectCountry, onSelectPort, onInvestigate }: TrafficDiscProps) {
  const [hover, setHover] = useState<DiscItem | null>(null);
  const risk = trafficExposure(report);

  const items = useMemo(() => {
    const out: Record<SectorId, DiscItem[]> = { countries: [], ports: [], ips: [] };
    if (!report) return out;
    out.countries = report.countries.slice(0, RINGS).map((c) => ({
      sector: 'countries',
      key: c.code,
      label: c.code,
      title: `${flagEmoji(c.code)} ${countryName(c.code)}`,
      value: c.connections,
      blocked: c.blocked,
      bytes: c.bytes,
      threat: c.threatIps > 0,
      country: c.code,
      extra: `${fmt(c.ips)} IPs${c.threatIps ? ` · ${c.threatIps} em listas de ameaça` : ''}`,
    }));
    out.ports = (report.ports ?? []).slice(0, RINGS).map((p) => ({
      sector: 'ports',
      key: String(p.port),
      label: String(p.port),
      title: `${p.service || 'Porta'} · ${p.port}/${p.proto}`,
      value: p.connections,
      blocked: p.blocked,
      bytes: p.bytes,
      threat: false,
      country: null,
      extra: `${fmt(p.sources)} origens · ${fmt(p.destinations)} destinos`,
    }));
    out.ips = report.ips.slice(0, RINGS).map((i) => ({
      sector: 'ips',
      key: i.ip,
      label: i.ip,
      title: i.ip,
      value: i.connections,
      blocked: i.blocked,
      bytes: i.bytes,
      threat: i.threats.length > 0,
      country: i.country,
      extra: `${i.country ? `${flagEmoji(i.country)} ${countryName(i.country)}` : 'sem país'}${i.asnOrg ? ` · ${i.asnOrg}` : ''}`,
    }));
    return out;
  }, [report]);

  const isSelected = (it: DiscItem) =>
    (it.sector === 'countries' && selectedCountry === it.key) || (it.sector === 'ports' && selectedPort === it.key);
  // Filtro cruzado: com um país escolhido, os IPs de outros países ficam apagados
  const dimmed = (it: DiscItem) => it.sector === 'ips' && !!selectedCountry && it.country !== selectedCountry;

  const click = (it: DiscItem) => {
    if (it.sector === 'countries') onSelectCountry(selectedCountry === it.key ? null : it.key);
    else if (it.sector === 'ports') onSelectPort(selectedPort === it.key ? '' : it.key);
    else onInvestigate(it.key);
  };

  const shown = hover;
  const empty = !report || report.totals.connections === 0;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_280px] gap-4 items-center">
      <svg viewBox="-120 0 940 700" className="w-full max-h-[620px] mx-auto" role="group" aria-label="Disco de tráfego: países, portas e IPs">
        <defs>
          <radialGradient id="tdCore" cx="50%" cy="50%" r="50%">
            <stop offset="0" stopColor={risk.color} stopOpacity=".35" />
            <stop offset="1" stopColor={risk.color} stopOpacity="0" />
          </radialGradient>
        </defs>

        <circle cx={CX} cy={CY} r={R_OUT + 20} fill="none" stroke="var(--fw-border)" strokeWidth="1" strokeDasharray="2 6" />
        <circle cx={CX} cy={CY} r={290} fill="none" stroke="var(--fw-border)" strokeWidth="1" />
        <circle cx={CX} cy={CY} r={R_IN - 18} fill="url(#tdCore)" />

        {SECTORS.map((s) => {
          const list = items[s.id];
          const max = Math.max(1, ...list.map((i) => i.value));
          const step = (R_OUT - R_IN) / RINGS;
          return (
            <g key={s.id}>
              {Array.from({ length: RINGS }, (_, idx) => {
                const r = R_OUT - idx * step; // o maior fica no anel externo
                const it = list[idx];
                const a0 = s.start;
                const a1 = s.start + SPAN;
                const frac = it ? Math.max(0.04, it.value / max) : 0;
                const aEnd = a0 + SPAN * frac;
                const blockedEnd = it && it.value > 0 ? a0 + (aEnd - a0) * Math.min(1, it.blocked / it.value) : a0;
                const color = it?.threat ? '#f87171' : s.color;
                const sel = it ? isSelected(it) : false;
                return (
                  <g key={idx}>
                    <path d={arcPath(r, a0, a1)} fill="none" stroke="var(--fw-border)" strokeWidth="5" strokeDasharray="2.5 2.5" opacity=".55" />
                    {it && (
                      <g
                        style={{ cursor: 'pointer', opacity: dimmed(it) ? 0.22 : 1, transition: 'opacity 200ms' }}
                        onMouseEnter={() => setHover(it)}
                        onMouseLeave={() => setHover((h) => (h === it ? null : h))}
                        onClick={() => click(it)}
                      >
                        {/* área de clique mais generosa que o traço */}
                        <path d={arcPath(r, a0, a1)} fill="none" stroke="transparent" strokeWidth={step} />
                        <path
                          d={arcPath(r, a0, aEnd)}
                          fill="none"
                          stroke={color}
                          strokeWidth={sel || shown === it ? 8 : 5.5}
                          strokeDasharray="3.2 2"
                          style={{ filter: sel ? `drop-shadow(0 0 6px ${color})` : undefined, transition: 'stroke-width 120ms' }}
                        />
                        {blockedEnd > a0 + 0.5 && (
                          <path d={arcPath(r, a0, blockedEnd)} fill="none" stroke="#ef4444" strokeWidth="2.2" strokeDasharray="3.2 2" opacity=".95" />
                        )}
                      </g>
                    )}
                  </g>
                );
              })}

              {/* hexágonos na órbita: os 3 maiores do setor, também clicáveis */}
              {list.slice(0, 3).map((it, i) => {
                const ang = s.start + SPAN * (0.2 + 0.3 * i);
                const [hx, hy] = pt(290, ang);
                const [lx, ly] = pt(322, ang);
                const right = Math.cos(rad(ang)) >= 0;
                const sel = isSelected(it);
                const color = it.threat ? '#f87171' : s.color;
                return (
                  <g
                    key={it.key}
                    style={{ cursor: 'pointer', opacity: dimmed(it) ? 0.25 : 1 }}
                    onMouseEnter={() => setHover(it)}
                    onMouseLeave={() => setHover((h) => (h === it ? null : h))}
                    onClick={() => click(it)}
                  >
                    <path d={hexPath(hx, hy, sel ? 12 : 9.5)} fill="var(--fw-surface)" stroke={color} strokeWidth="1.6" style={{ filter: sel ? `drop-shadow(0 0 6px ${color})` : undefined }} />
                    <text x={lx} y={ly} textAnchor={right ? 'start' : 'end'} dominantBaseline="central" fontSize="11" fontWeight={600} fill={color} style={{ fontFamily: 'var(--font-mono, ui-monospace, monospace)' }}>
                      {it.label.length > 15 ? `${it.label.slice(0, 14)}…` : it.label} · {fmt(it.value)}
                    </text>
                  </g>
                );
              })}

              <text
                x={pt(R_OUT + 17, s.start + SPAN / 2)[0]}
                y={pt(R_OUT + 17, s.start + SPAN / 2)[1]}
                textAnchor="middle"
                dominantBaseline="central"
                fontSize="9"
                letterSpacing="1.5"
                fontWeight={700}
                fill={s.color}
                opacity=".85"
              >
                {s.label.toUpperCase()}
              </text>
            </g>
          );
        })}

        {/* centro: exposição do tráfego */}
        <circle cx={CX} cy={CY} r={R_IN - 38} fill="var(--fw-surface)" stroke={risk.color} strokeWidth="3" style={{ filter: `drop-shadow(0 0 8px ${risk.color})` }} />
        <text x={CX} y={CY - 4} textAnchor="middle" dominantBaseline="central" fontSize={risk.level.length > 7 ? 15 : 20} fontWeight={700} fill="var(--fw-heading)">
          {risk.level}
        </text>
        <text x={CX} y={CY + 20} textAnchor="middle" fontSize="8" letterSpacing="1.5" fontWeight={700} fill={risk.color}>
          EXPOSIÇÃO
        </text>
      </svg>

      <div className="space-y-3 text-xs">
        <div className="glass-card p-3 min-h-[148px]">
          <p className="eyebrow">{shown ? SECTORS.find((s) => s.id === shown.sector)?.label : 'Passe o mouse'}</p>
          {shown ? (
            <>
              <p className="mt-1 text-sm font-semibold text-[var(--fw-heading)] break-all">{shown.title}</p>
              <p className="mt-1 text-[var(--fw-text-muted)]">{shown.extra}</p>
              <dl className="mt-2 grid grid-cols-3 gap-2 tabular-nums">
                <div>
                  <dt className="text-[var(--fw-text-subtle)]">Conexões</dt>
                  <dd className="font-semibold text-[var(--fw-heading)]">{fmt(shown.value)}</dd>
                </div>
                <div>
                  <dt className="text-[var(--fw-text-subtle)]">Bloq.</dt>
                  <dd className="font-semibold text-red-500">{fmt(shown.blocked)}</dd>
                </div>
                <div>
                  <dt className="text-[var(--fw-text-subtle)]">Volume</dt>
                  <dd className="font-semibold text-[var(--fw-heading)]">{formatBytes(shown.bytes)}</dd>
                </div>
              </dl>
              <p className="mt-2 text-[11px] text-[var(--fw-text-subtle)]">
                {shown.sector === 'ips' ? 'Clique para investigar este IP nos eventos.' : shown.sector === 'ports' ? 'Clique para filtrar a tela por esta porta.' : 'Clique para destacar este país e seus IPs.'}
              </p>
            </>
          ) : (
            <p className="mt-1 text-[var(--fw-text-muted)]">
              {empty ? 'Sem conexões externas no período.' : 'Cada anel é um item; o arco mostra o volume e o trecho vermelho, o que foi bloqueado. Clique para filtrar.'}
            </p>
          )}
        </div>

        <ul className="space-y-1.5" aria-label="Legenda">
          {SECTORS.map((s) => (
            <li key={s.id} className="flex items-center gap-2 text-[var(--fw-text-muted)]">
              <span className="h-2 w-5 rounded-full" style={{ background: s.color }} />
              {s.label} <span className="text-[var(--fw-text-subtle)]">· top {RINGS}</span>
            </li>
          ))}
          <li className="flex items-center gap-2 text-[var(--fw-text-muted)]">
            <span className="h-2 w-5 rounded-full bg-red-500" /> Bloqueadas / em lista de ameaça
          </li>
        </ul>

        {(selectedCountry || selectedPort) && (
          <div className="flex flex-wrap gap-1.5">
            {selectedCountry && (
              <button type="button" className="chip-pill" onClick={() => onSelectCountry(null)}>
                {flagEmoji(selectedCountry)} {countryName(selectedCountry)} ✕
              </button>
            )}
            {selectedPort && (
              <button type="button" className="chip-pill" onClick={() => onSelectPort('')}>
                porta {selectedPort} ✕
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
