/** Primitivos visuais compartilhados pelos gráficos de todos os ambientes (AWS, SonicWall e FortiGate). */
import { useEffect, useRef, useState, type ReactElement, type ReactNode } from 'react';
import { ReferenceArea } from 'recharts';

/** Degradês das séries (do início ao fim da linha): azul → ciano, âmbar e vermelho → rosa. */
export const GRAD = {
  requests: ['#3b82f6', '#22d3ee'],
  p95: ['#ffb020', '#ff7a1a'],
  errors: ['#ff5a4f', '#ff7aa8'],
  teal: ['#14b8a6', '#5eead4'],
  violet: ['#8b5cf6', '#c4b5fd'],
} as const;

/** Anima só na primeira exibição: nas atualizações (modo TV) o gráfico troca os dados sem "piscar". */
export function useIntroAnimation(ms = 1100): boolean {
  const [intro, setIntro] = useState(true);
  useEffect(() => {
    const t = setTimeout(() => setIntro(false), ms);
    return () => clearTimeout(t);
  }, [ms]);
  return intro;
}

export const AXIS_TICK = { fontSize: 10, fill: 'var(--fw-text-faint)' } as const;

/** Linha chata (todos os valores iguais) tem altura zero e some com degradê por caixa: usa cor sólida. */
export const strokeFor = (id: string, values: Array<number | null>, fallback: string): string =>
  new Set(values.filter((v) => v !== null)).size > 1 ? `url(#${id})` : fallback;

export interface TipRow { dataKey?: string | number; value?: number | string | null; payload?: Record<string, unknown> & { t?: string } }

/** Dica flutuante de vidro: horário no topo e uma linha por série com marcador luminoso. */
export function ChartTip({ active, payload, rows, title }: { active?: boolean; payload?: TipRow[]; title?: (row: Record<string, unknown>) => string; rows: Record<string, { name: string; color: string; fmt: (v: number) => string }> }) {
  if (!active || !payload?.length) return null;
  const items = payload.filter((p) => p.value !== null && p.value !== undefined && rows[String(p.dataKey)]);
  if (items.length === 0) return null;
  return (
    <div className="chart-tip">
      <div className="text-[11px] mb-1.5" style={{ color: '#94a3b8' }}>{title ? title(payload[0]?.payload ?? {}) : payload[0]?.payload?.t}</div>
      {items.map((p) => {
        const r = rows[String(p.dataKey)];
        return (
          <div key={String(p.dataKey)} className="flex items-center gap-2 py-0.5">
            <span className="glow-dot" style={{ ['--c' as string]: r.color }} />
            <span style={{ color: '#cbd5e1' }}>{r.name}</span>
            <span className="ml-auto pl-4 font-semibold tabular-nums">{r.fmt(Number(p.value))}</span>
          </div>
        );
      })}
    </div>
  );
}

/** Marcador do valor mais recente: ponto branco com anel pulsante e um selo com o valor, à esquerda do ponto. */
export function latestMarker(text: string, color: string) {
  const w = text.length * 6.6 + 18;
  return function Marker(p: { cx?: number; cy?: number }): ReactElement<SVGElement> {
    const { cx = 0, cy = 0 } = p;
    return (
      <g>
        <circle cx={cx} cy={cy} r={5} fill="none" stroke={color} strokeWidth={1.5} className="pulse-ring" />
        <rect x={cx - w - 12} y={cy - 28} width={w} height={22} rx={11} fill={color} />
        <text x={cx - w / 2 - 12} y={cy - 13} textAnchor="middle" fontSize={11} fontWeight={700} fill="#04210f" className="tabular-nums">{text}</text>
        <circle cx={cx} cy={cy} r={5} fill="#fff" stroke={color} strokeWidth={2.5} />
      </g>
    );
  };
}

/** Legenda em chips, como nos painéis de referência: marcador luminoso, nome e valor atual. */
export function ChipLegend({ items }: { items: Array<{ color: string; label: string; value?: string }> }) {
  return (
    <div className="flex flex-wrap gap-2 pb-2">
      {items.map((i) => (
        <span key={i.label} className="chip-pill" style={{ ['--c' as string]: i.color }}>
          <span className="dot" />
          {i.label}
          {i.value && <b className="tabular-nums" style={{ color: i.color }}>{i.value}</b>}
        </span>
      ))}
    </div>
  );
}

export function SeriesDefs({ id, series }: { id: string; series: Array<{ key: keyof typeof GRAD; fill?: boolean }> }) {
  return (
    <defs>
      {series.map(({ key, fill }) => (
        <g key={key}>
          <linearGradient id={`${key}-s-${id}`} x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor={GRAD[key][0]} />
            <stop offset="100%" stopColor={GRAD[key][1]} />
          </linearGradient>
          <linearGradient id={`${key}-f-${id}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={GRAD[key][0]} stopOpacity={fill ? 0.42 : 1} />
            <stop offset="100%" stopColor={GRAD[key][1]} stopOpacity={fill ? 0.02 : 0.55} />
          </linearGradient>
        </g>
      ))}
    </defs>
  );
}


export const nfBr = (n: number): string => n.toLocaleString('pt-BR');


/** Animação mais lenta que o padrão do recharts (barras 400 ms, linhas 1,5 s): barras 900 ms e linhas 1,5 s. */
export const ANIM_BAR_MS = 900;
export const ANIM_LINE_MS = 1500;

/**
 * Estilo "Barras" ou "Barras + linha" de um gráfico, lembrado no navegador por `storageKey`.
 * `animate` fica ligado na primeira exibição e quando o usuário troca o estilo.
 */
export function useBarLineStyle(storageKey: string): { withLine: boolean; animate: boolean; choose: (withLine: boolean) => void } {
  const intro = useIntroAnimation();
  const key = `fwaudit:chart-style:${storageKey}`;
  const [withLine, setWithLine] = useState(() => {
    try {
      return localStorage.getItem(key) !== 'bars';
    } catch {
      return true;
    }
  });
  const [toggled, setToggled] = useState(false);
  const choose = (v: boolean) => {
    setWithLine(v);
    setToggled(true);
    try {
      localStorage.setItem(key, v ? 'bars-line' : 'bars');
    } catch {
      /* sem armazenamento: só não lembra a escolha */
    }
  };
  return { withLine, animate: intro || toggled, choose };
}

/** Seletor "Barras | Barras + linha". */
export function BarLineToggle({ withLine, onChange, className = '' }: { withLine: boolean; onChange: (withLine: boolean) => void; className?: string }) {
  const seg = (active: boolean) =>
    `whitespace-nowrap px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors ${active ? 'bg-[var(--fw-surface)] text-[var(--fw-heading)] shadow-xs' : 'text-[var(--fw-text-muted)] hover:text-[var(--fw-heading)]'}`;
  return (
    <div className={`inline-flex shrink-0 gap-0.5 rounded-lg bg-[var(--fw-surface-alt)] p-0.5 ${className}`} role="group" aria-label="Estilo do gráfico">
      <button type="button" aria-pressed={!withLine} onClick={() => onChange(false)} className={seg(!withLine)}>
        Barras
      </button>
      <button type="button" aria-pressed={withLine} onClick={() => onChange(true)} className={seg(withLine)}>
        Barras + linha
      </button>
    </div>
  );
}

export type TimeRangePick = (fromMs: number, toMs: number) => void;

/**
 * Seleção por arraste sobre um gráfico de série temporal (eixo X = índice do ponto): ao soltar, devolve o
 * intervalo [início do primeiro ponto, fim do último ponto] para o filtro de período.
 */
export function useRangeDrag(times: string[], onSelect?: TimeRangePick) {
  const [sel, setSel] = useState<{ a: number; b: number } | null>(null);
  const selRef = useRef(sel);
  selRef.current = sel;
  const at = (s: unknown): number | null => {
    const st = s as { activeTooltipIndex?: number | string | null; activeLabel?: number | string | null };
    const n = Number(st?.activeTooltipIndex ?? st?.activeLabel);
    return Number.isInteger(n) && n >= 0 && n < times.length ? n : null;
  };
  const finish = () => {
    const cur = selRef.current;
    setSel(null);
    if (!cur || cur.a === cur.b || !onSelect) return;
    const lo = Math.min(cur.a, cur.b);
    const hi = Math.max(cur.a, cur.b);
    const step = times.length > 1 ? Date.parse(times[1]) - Date.parse(times[0]) : 60_000;
    onSelect(Date.parse(times[lo]), Date.parse(times[hi]) + step);
  };
  const chartProps = onSelect
    ? {
        onMouseDown: (s: unknown) => {
          const i = at(s);
          if (i !== null) setSel({ a: i, b: i });
        },
        onMouseMove: (s: unknown) => {
          const i = at(s);
          if (i !== null && selRef.current) setSel({ a: selRef.current.a, b: i });
        },
        onMouseUp: finish,
        onMouseLeave: () => setSel(null),
      }
    : {};
  const area = (yAxisId?: string | number): ReactNode =>
    sel && sel.a !== sel.b ? (
      <ReferenceArea yAxisId={yAxisId} x1={Math.min(sel.a, sel.b)} x2={Math.max(sel.a, sel.b)} fill="#38bdf8" fillOpacity={0.18} stroke="#38bdf8" strokeOpacity={0.7} ifOverflow="visible" />
    ) : null;
  return { chartProps, area, active: Boolean(onSelect) };
}

export function RangeHint() {
  return <p className="mt-1 text-[10px] text-[var(--fw-text-faint)]">Dica: arraste sobre um pico do gráfico para filtrar exatamente esse intervalo.</p>;
}
