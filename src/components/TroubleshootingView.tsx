import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Bar, CartesianGrid, ComposedChart, Line, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Check, Copy, Download, Globe2, Loader2, Network, Play, Search, Square, Wrench } from 'lucide-react';
import type { FirewallVendor } from '../types.ts';
import { vendorApiUrl } from '../utils/vendorApi.ts';
import { countryName, flagEmoji } from '../utils/countryNames.ts';
import {
  buildTasks,
  parseHosts,
  type PingResult,
  type TcpResult,
  type TestMode,
  type TestStreamLine,
  type WhoisResult,
  type DnsResult,
  DNS_RECORD_TYPES,
  DNS_SERVER_PRESETS,
} from '../../shared/troubleshooting.ts';
import { AXIS_TICK, ChartTip, type TipRow } from './chartKit.tsx';

interface Props {
  vendor: FirewallVendor;
  /** IP vindo de outra tela (ex.: Behavior) para consultar assim que a página abrir. */
  initialWhois?: string;
  onConsumeInitialWhois?: () => void;
  onInvestigate: (query: string) => void;
}

const fmt = (n: number) => n.toLocaleString('pt-BR');
const PALETTE = ['#38bdf8', '#2dd4bf', '#fbbf24', '#a78bfa', '#fb7185', '#4ade80', '#f97316', '#60a5fa'];

const segment = (active: boolean) =>
  `px-3 py-1.5 text-xs font-semibold rounded-md transition-colors ${
    active ? 'bg-white text-[var(--fw-heading)] shadow-xs' : 'text-[var(--fw-text-muted)] hover:text-[var(--fw-heading)]'
  }`;
const inputCls =
  'w-full px-3 py-2 text-xs font-mono border rounded-md bg-[var(--fw-bg-input)] border-[var(--fw-border-strong)] focus:outline-none focus:ring-2 focus:ring-[var(--fw-accent-mid)]';
const presetCls = 'px-2.5 py-1 text-[11px] rounded-full border border-[var(--fw-border-strong)] text-[var(--fw-text-body)] hover:text-[var(--fw-heading)] hover:border-[var(--fw-accent-mid)]';

function download(content: string, name: string, mime: string) {
  const url = URL.createObjectURL(new Blob([content], { type: mime }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

// ---------------------------------------------------------------------------
// Teste de portas e ping
// ---------------------------------------------------------------------------

const STATUS_STYLE: Record<string, string> = {
  OPEN: 'bg-emerald-500/15 text-emerald-500',
  CLOSED: 'bg-red-500/15 text-red-500',
  TIMEOUT: 'bg-amber-500/15 text-amber-500',
  BLOCKED: 'bg-violet-500/15 text-violet-400',
  ERROR: 'bg-red-500/15 text-red-500',
};

function PortTester({ vendor }: { vendor: FirewallVendor }) {
  const [hosts, setHosts] = useState('google.com\ncloudflare.com\n1.1.1.1');
  const [ports, setPorts] = useState('80, 443, 22, 53');
  const [mode, setMode] = useState<TestMode>('tcp');
  const [timeoutSec, setTimeoutSec] = useState(1.5);
  const [concurrency, setConcurrency] = useState(25);
  const [checkSsl, setCheckSsl] = useState(false);
  const [loop, setLoop] = useState(false);
  const [interval, setIntervalSec] = useState(5);

  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [cycles, setCycles] = useState(0);
  const [progress, setProgress] = useState({ done: 0, total: 0 });
  const [duration, setDuration] = useState(0);
  const [tcp, setTcp] = useState<Map<string, TcpResult>>(new Map());
  const [pings, setPings] = useState<Map<string, PingResult>>(new Map());
  const [history, setHistory] = useState<Array<Record<string, number | null | string>>>([]);
  const [filter, setFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');

  const abortRef = useRef<AbortController | null>(null);
  const stopRef = useRef(false);
  const timerRef = useRef<number | null>(null);

  const uniqueHosts = useMemo(() => [...new Set(parseHosts(hosts).map((h) => h.host))], [hosts]);
  const taskCount = useMemo(() => (mode === 'ping' ? uniqueHosts.length : buildTasks(hosts, ports).length), [hosts, ports, mode, uniqueHosts.length]);

  const runCycle = useCallback(async (): Promise<void> => {
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const startedAt = performance.now();
    const cycleTcp: TcpResult[] = [];
    const cyclePing: PingResult[] = [];
    setError(null);
    setProgress({ done: 0, total: 0 });
    const res = await fetch(vendorApiUrl(vendor, '/troubleshooting/test'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hosts, ports, mode, timeout: timeoutSec, concurrency, checkSsl }),
      signal: ctrl.signal,
    });
    if (!res.ok || !res.body) {
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let done = 0;
    const handle = (line: TestStreamLine) => {
      if (line.type === 'start') setProgress({ done: 0, total: line.total + (line.mode === 'both' ? line.hosts : 0) });
      else if (line.type === 'tcp') {
        cycleTcp.push(line.data);
        done += 1;
        setTcp((m) => new Map(m).set(`${line.data.host}:${line.data.port}`, line.data));
        setProgress((p) => ({ ...p, done }));
      } else if (line.type === 'ping') {
        cyclePing.push(line.data);
        done += 1;
        setPings((m) => new Map(m).set(line.data.host, line.data));
        setProgress((p) => ({ ...p, done }));
      } else if (line.type === 'error') setError(line.message);
    };
    for (;;) {
      const { value, done: finished } = await reader.read();
      if (finished) break;
      buffer += decoder.decode(value, { stream: true });
      let nl = buffer.indexOf('\n');
      while (nl >= 0) {
        const raw = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (raw) {
          try {
            handle(JSON.parse(raw) as TestStreamLine);
          } catch {
            /* linha parcial ou inválida: ignora */
          }
        }
        nl = buffer.indexOf('\n');
      }
    }
    setDuration((performance.now() - startedAt) / 1000);
    // Um ponto do gráfico por host: menor latência entre as portas abertas, ou o RTT do ping
    const point: Record<string, number | null | string> = { t: new Date().toLocaleTimeString('pt-BR') };
    for (const h of uniqueHosts) {
      const lat = cycleTcp.filter((r) => r.host === h && r.open && r.latencyMs !== null).map((r) => r.latencyMs as number);
      const rtt = cyclePing.find((p) => p.host === h && p.success)?.rttMs ?? null;
      const best = lat.length > 0 ? Math.min(...lat) : rtt;
      point[h] = best;
    }
    // Erros do ciclo (testes TCP que falharam + pings sem resposta) e latência média entre os hosts
    point.errors = cycleTcp.filter((r) => !r.open).length + cyclePing.filter((p) => !p.success).length;
    const bests = uniqueHosts.map((h) => point[h]).filter((v): v is number => typeof v === 'number');
    point.avg = bests.length ? Math.round((bests.reduce((a, b) => a + b, 0) / bests.length) * 10) / 10 : null;
    setHistory((h) => [...h, point].slice(-60));
    setCycles((c) => c + 1);
  }, [vendor, hosts, ports, mode, timeoutSec, concurrency, checkSsl, uniqueHosts]);

  const stop = useCallback(() => {
    stopRef.current = true;
    abortRef.current?.abort();
    if (timerRef.current) window.clearTimeout(timerRef.current);
    setRunning(false);
  }, []);

  const start = useCallback(async () => {
    stopRef.current = false;
    setRunning(true);
    setTcp(new Map());
    setPings(new Map());
    setHistory([]);
    setCycles(0);
    const loopOnce = async () => {
      try {
        await runCycle();
      } catch (err) {
        if ((err as Error).name === 'AbortError') return;
        setError(err instanceof Error ? err.message : 'Falha ao executar o teste.');
        stopRef.current = true;
      }
      if (stopRef.current || !loop) {
        setRunning(false);
        return;
      }
      timerRef.current = window.setTimeout(() => void loopOnce(), Math.max(1, interval) * 1000);
    };
    await loopOnce();
  }, [runCycle, loop, interval]);

  useEffect(() => () => stop(), [stop]);

  const rows = useMemo(() => [...tcp.values()].sort((a, b) => a.host.localeCompare(b.host) || a.port - b.port), [tcp]);
  const filtered = rows.filter((r) => {
    if (statusFilter === 'open' && !r.open) return false;
    if (statusFilter === 'closed' && r.open) return false;
    const q = filter.trim().toLowerCase();
    return !q || `${r.host} ${r.port} ${r.status} ${r.error ?? ''} ${r.banner} ${r.resolvedIp ?? ''}`.toLowerCase().includes(q);
  });
  const open = rows.filter((r) => r.open).length;

  const hostStatus = uniqueHosts.map((h, i) => {
    const hostRows = rows.filter((r) => r.host === h);
    const ping = pings.get(h);
    const up = hostRows.some((r) => r.open) || ping?.success === true;
    const known = hostRows.length > 0 || !!ping;
    const lat = history.length > 0 ? (history[history.length - 1][h] as number | null) : null;
    return { host: h, color: PALETTE[i % PALETTE.length], up, known, lat, open: hostRows.filter((r) => r.open).length, total: hostRows.length };
  });
  const tipRows: Record<string, { name: string; color: string; fmt: (v: number) => string }> = {
    errors: { name: 'Erros', color: '#f43f5e', fmt: (v) => String(v) },
    avg: { name: 'Latência média', color: '#FF8A63', fmt: (v) => `${v.toFixed(1)} ms` },
    ...Object.fromEntries(uniqueHosts.map((h, i) => [h, { name: h, color: PALETTE[i % PALETTE.length], fmt: (v: number) => `${v.toFixed(1)} ms` }])),
  };

  const exportCsv = () => {
    const head = ['host', 'ip', 'porta', 'status', 'latencia_ms', 'banner', 'ssl', 'erro'];
    const lines = rows.map((r) => [r.host, r.resolvedIp ?? '', r.port, r.status, r.latencyMs ?? '', r.banner.replace(/\s+/g, ' '), r.sslInfo ?? '', r.error ?? ''].map((v) => `"${String(v).replace(/"/g, '""')}"`).join(','));
    download([head.join(','), ...lines].join('\n'), 'troubleshooting-portas.csv', 'text/csv');
  };

  return (
    <div className="space-y-4">
      <section className="glass-card p-4 space-y-3" aria-label="Configuração do teste">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1 p-1 bg-[var(--fw-surface-alt)] rounded-md" role="group" aria-label="Tipo de teste">
            {(
              [
                ['tcp', 'Portas TCP'],
                ['ping', 'Ping (ICMP)'],
                ['both', 'Ping + TCP'],
              ] as Array<[TestMode, string]>
            ).map(([id, label]) => (
              <button key={id} type="button" onClick={() => setMode(id)} aria-pressed={mode === id} className={segment(mode === id)}>
                {label}
              </button>
            ))}
          </div>
          <p className="text-[11px] text-[var(--fw-text-muted)]">Os testes partem do servidor do NetAnalyzer, não do seu computador.</p>
        </div>

        <div className="grid gap-3 lg:grid-cols-2">
          <label className="text-xs text-[var(--fw-text-muted)] space-y-1 block">
            Destinos (IP ou nome, um por linha ou separados por vírgula; aceita host:porta)
            <textarea value={hosts} onChange={(e) => setHosts(e.target.value)} rows={5} className={inputCls} placeholder={'google.com\n192.168.1.1\ngithub.com:443'} spellCheck={false} />
            <span className="flex flex-wrap gap-1.5 pt-1">
              <button type="button" className={presetCls} onClick={() => setHosts('google.com\ncloudflare.com\n1.1.1.1\n8.8.8.8')}>
                DNS e web públicos
              </button>
              <button type="button" className={presetCls} onClick={() => setHosts('192.168.1.1\n10.0.0.1')}>
                Rede local
              </button>
            </span>
          </label>
          {mode !== 'ping' && (
            <label className="text-xs text-[var(--fw-text-muted)] space-y-1 block">
              Portas (listas e faixas: 80, 443, 8080-8085)
              <input value={ports} onChange={(e) => setPorts(e.target.value)} className={inputCls} spellCheck={false} />
              <span className="flex flex-wrap gap-1.5 pt-1">
                {(
                  [
                    ['Web', '80, 443'],
                    ['Comuns', '21, 22, 23, 25, 53, 80, 110, 143, 443, 3389'],
                    ['Bancos', '3306, 5432, 1433, 27017, 6379'],
                    ['Dev / APIs', '8000, 8080, 8443, 3000, 8088'],
                  ] as const
                ).map(([label, value]) => (
                  <button key={label} type="button" className={presetCls} onClick={() => setPorts(value)}>
                    {label}
                  </button>
                ))}
              </span>
            </label>
          )}
        </div>

        <div className="flex flex-wrap items-end gap-4 text-xs text-[var(--fw-text-muted)]">
          <label className="space-y-1">
            Timeout (s)
            <input type="number" min={0.5} max={10} step={0.5} value={timeoutSec} onChange={(e) => setTimeoutSec(Number(e.target.value) || 1.5)} className={`${inputCls} w-24`} />
          </label>
          <label className="space-y-1">
            Paralelismo
            <input type="number" min={1} max={50} value={concurrency} onChange={(e) => setConcurrency(Number(e.target.value) || 25)} className={`${inputCls} w-24`} />
          </label>
          {mode !== 'ping' && (
            <label className="inline-flex items-center gap-2 pb-2">
              <input type="checkbox" checked={checkSsl} onChange={(e) => setCheckSsl(e.target.checked)} /> Handshake SSL/TLS
            </label>
          )}
          <label className="inline-flex items-center gap-2 pb-2">
            <input type="checkbox" checked={loop} onChange={(e) => setLoop(e.target.checked)} /> Monitorar continuamente a cada
            <input type="number" min={1} max={60} value={interval} onChange={(e) => setIntervalSec(Number(e.target.value) || 5)} className={`${inputCls} w-16`} /> s
          </label>
          <div className="ml-auto flex items-center gap-2">
            <span className="text-[11px] tabular-nums">{fmt(taskCount)} teste(s) por ciclo</span>
            {running ? (
              <button type="button" onClick={stop} className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-md bg-red-500 text-white hover:opacity-90">
                <Square className="w-3.5 h-3.5" aria-hidden="true" /> Parar
              </button>
            ) : (
              <button type="button" onClick={() => void start()} disabled={taskCount === 0} className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-md bg-[var(--fw-accent-mid)] text-white hover:opacity-90 disabled:opacity-50">
                <Play className="w-3.5 h-3.5" aria-hidden="true" /> Executar
              </button>
            )}
          </div>
        </div>
        {error && (
          <p role="alert" className="text-xs rounded-md px-3 py-2 bg-red-500/10 text-red-500 border border-red-500/30">
            {error}
          </p>
        )}
      </section>

      {(running || cycles > 0) && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            {[
              ['Ciclos', fmt(cycles), '#38bdf8'],
              ['Portas abertas', fmt(open), '#34d399'],
              ['Fechadas / falhas', fmt(rows.length - open), '#f87171'],
              ['Testes por ciclo', fmt(progress.total), '#a78bfa'],
              ['Duração do ciclo', `${duration.toFixed(1)} s`, '#fbbf24'],
            ].map(([label, value, color]) => (
              <div key={label} className="glass-card p-3" style={{ ['--glow' as string]: color }}>
                <p className="eyebrow">{label}</p>
                <p className="mt-1 text-xl font-semibold tabular-nums text-[var(--fw-heading)]">{value}</p>
              </div>
            ))}
          </div>
          {running && progress.total > 0 && (
            <div className="h-1.5 rounded-full bg-[var(--fw-border)] overflow-hidden" role="progressbar" aria-valuenow={progress.done} aria-valuemax={progress.total}>
              <div className="h-full rounded-full transition-all" style={{ width: `${Math.min(100, (progress.done / progress.total) * 100)}%`, background: 'linear-gradient(90deg,#3b82f6,#22d3ee)' }} />
            </div>
          )}

          <section className="glass-card p-4" aria-label="Estado dos destinos">
            <h3 className="eyebrow">Destinos</h3>
            <div className="mt-2 flex flex-wrap gap-2">
              {hostStatus.map((h) => (
                <span key={h.host} className="chip-pill" title={h.known ? `${h.open}/${h.total} porta(s) aberta(s)` : 'aguardando'}>
                  <span className="dot" style={{ background: !h.known ? '#64748b' : h.up ? '#34d399' : '#f87171' }} />
                  <span className="font-mono">{h.host}</span>
                  {h.lat !== null && <span className="text-[var(--fw-text-muted)] tabular-nums">{h.lat.toFixed(1)} ms</span>}
                </span>
              ))}
            </div>
            {history.length > 1 && (
              <div className="mt-3 h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart data={history} margin={{ left: 0, right: 0, top: 8, bottom: 0 }}>
                    <defs>
                      <linearGradient id="tsErr" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#f43f5e" stopOpacity={0.95} />
                        <stop offset="100%" stopColor="#f43f5e" stopOpacity={0.18} />
                      </linearGradient>
                      <linearGradient id="tsAvg" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#FF8A63" stopOpacity={0.55} />
                        <stop offset="100%" stopColor="#D4501F" stopOpacity={0.08} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="2 6" stroke="var(--fw-border)" vertical={false} />
                    <XAxis dataKey="t" tick={AXIS_TICK} tickLine={false} axisLine={false} minTickGap={36} />
                    <YAxis yAxisId="ms" tick={AXIS_TICK} tickLine={false} axisLine={false} width={44} unit=" ms" />
                    <YAxis yAxisId="err" orientation="right" allowDecimals={false} tick={{ ...AXIS_TICK, fill: '#f43f5e' }} tickLine={false} axisLine={false} width={28} />
                    <Tooltip content={(p) => <ChartTip active={p.active} payload={p.payload as unknown as TipRow[]} rows={tipRows} />} />
                    <Bar yAxisId="ms" dataKey="avg" fill="url(#tsAvg)" radius={[6, 6, 0, 0]} maxBarSize={22} isAnimationActive={false} />
                    <Bar yAxisId="err" dataKey="errors" fill="url(#tsErr)" radius={[6, 6, 0, 0]} maxBarSize={22} isAnimationActive={false} />
                    {uniqueHosts.map((h, i) => (
                      <Line key={h} yAxisId="ms" type="monotone" dataKey={h} stroke={PALETTE[i % PALETTE.length]} strokeWidth={2.4} dot={{ r: 2.5 }} connectNulls={false} isAnimationActive={false} />
                    ))}
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            )}
          </section>

          {pings.size > 0 && (
            <section className="glass-card p-4" aria-label="Resultados de ping">
              <h3 className="eyebrow">Ping</h3>
              <table className="mt-2 w-full text-xs">
                <thead>
                  <tr className="text-left text-[var(--fw-text-muted)]">
                    <th className="py-1 pr-3 font-medium">Host</th>
                    <th className="py-1 pr-3 font-medium">Resultado</th>
                    <th className="py-1 font-medium text-right">RTT</th>
                  </tr>
                </thead>
                <tbody>
                  {[...pings.values()].map((p) => (
                    <tr key={p.host} className="border-t border-[var(--fw-border)]">
                      <td className="py-1.5 pr-3 font-mono">{p.host}</td>
                      <td className={`py-1.5 pr-3 ${p.success ? 'text-emerald-500' : 'text-red-500'}`}>{p.success ? 'Respondeu' : p.error ?? 'Sem resposta'}</td>
                      <td className="py-1.5 text-right tabular-nums">{p.rttMs !== null ? `${p.rttMs} ms` : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          {rows.length > 0 && (
            <section className="glass-card p-4" aria-label="Resultados por porta">
              <div className="flex flex-wrap items-center gap-2">
                <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filtrar por host, porta, status ou banner…" className={`${inputCls} max-w-xs`} />
                <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className={`${inputCls} max-w-36`} aria-label="Filtro de status">
                  <option value="all">Todos</option>
                  <option value="open">Abertas</option>
                  <option value="closed">Fechadas / falhas</option>
                </select>
                <span className="ml-auto flex gap-2">
                  <button type="button" onClick={exportCsv} className={`${presetCls} inline-flex items-center gap-1`}>
                    <Download className="w-3 h-3" aria-hidden="true" /> CSV
                  </button>
                  <button type="button" onClick={() => download(JSON.stringify(rows, null, 2), 'troubleshooting-portas.json', 'application/json')} className={`${presetCls} inline-flex items-center gap-1`}>
                    <Download className="w-3 h-3" aria-hidden="true" /> JSON
                  </button>
                </span>
              </div>
              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="text-left text-[var(--fw-text-muted)]">
                      <th className="py-1.5 pr-3 font-medium">Host</th>
                      <th className="py-1.5 pr-3 font-medium">IP</th>
                      <th className="py-1.5 pr-3 font-medium">Porta</th>
                      <th className="py-1.5 pr-3 font-medium">Status</th>
                      <th className="py-1.5 pr-3 font-medium text-right">Latência</th>
                      <th className="py-1.5 font-medium">Detalhes / banner / erro</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map((r) => (
                      <tr key={`${r.host}:${r.port}`} className="border-t border-[var(--fw-border)]">
                        <td className="py-1.5 pr-3 font-mono">{r.host}</td>
                        <td className="py-1.5 pr-3 font-mono text-[var(--fw-text-muted)]">{r.resolvedIp ?? '—'}</td>
                        <td className="py-1.5 pr-3 font-mono">{r.port}</td>
                        <td className="py-1.5 pr-3">
                          <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${STATUS_STYLE[r.status] ?? ''}`}>{r.status}</span>
                        </td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{r.latencyMs !== null ? `${r.latencyMs} ms` : '—'}</td>
                        <td className="py-1.5 text-[var(--fw-text-muted)] break-all">{r.sslInfo ?? (r.banner || r.error || '—')}</td>
                      </tr>
                    ))}
                    {filtered.length === 0 && (
                      <tr>
                        <td colSpan={6} className="py-3 text-center text-[var(--fw-text-muted)]">
                          Nenhum resultado com esse filtro.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// WHOIS / informações de um IP
// ---------------------------------------------------------------------------

function Fact({ label, value, mono = false }: { label: string; value: React.ReactNode; mono?: boolean }) {
  if (value === null || value === undefined || value === '') return null;
  return (
    <div className="rounded-lg bg-[var(--fw-surface-alt)] p-2.5 min-w-0">
      <p className="eyebrow">{label}</p>
      <p className={`mt-0.5 text-sm text-[var(--fw-heading)] break-words ${mono ? 'font-mono' : ''}`}>{value}</p>
    </div>
  );
}

const dateBr = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString('pt-BR') : null);
const ROLE_LABEL: Record<string, string> = { abuse: 'Abuso', registrant: 'Titular', technical: 'Técnico', administrative: 'Administrativo', noc: 'NOC', registrar: 'Registrador' };

function summaryText(r: WhoisResult): string {
  const org = r.rdap?.organization ?? r.rdap?.name ?? r.asnOrg ?? 'desconhecido';
  const abuse = r.rdap?.contacts.find((c) => c.role === 'abuse' && c.email)?.email;
  return [
    `IP: ${r.ip}${r.kind === 'domain' ? ` (de ${r.query})` : ''}`,
    `Organização: ${org}`,
    r.asn ? `ASN: AS${r.asn}${r.asnOrg ? ` (${r.asnOrg})` : ''}` : null,
    r.rdap?.range ? `Faixa: ${r.rdap.range}` : null,
    r.rdap?.cidr.length ? `CIDR: ${r.rdap.cidr.join(', ')}` : null,
    r.country ? `País: ${countryName(r.country)}` : null,
    r.reverseDns ? `DNS reverso: ${r.reverseDns}` : null,
    abuse ? `Contato de abuso: ${abuse}` : null,
    r.threats.length > 0 ? `Listas de ameaça: ${r.threats.map((t) => t.list).join(', ')}` : null,
  ]
    .filter(Boolean)
    .join('\n');
}

function WhoisPanel({
  vendor,
  initial,
  onConsumeInitial,
  onInvestigate,
}: {
  vendor: FirewallVendor;
  initial?: string;
  onConsumeInitial?: () => void;
  onInvestigate: (q: string) => void;
}) {
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<WhoisResult | null>(null);
  const [copied, setCopied] = useState(false);
  const ctrlRef = useRef<AbortController | null>(null);

  const lookup = useCallback(
    async (raw: string) => {
      const q = raw.trim();
      if (!q) return;
      ctrlRef.current?.abort();
      const ctrl = new AbortController();
      ctrlRef.current = ctrl;
      setQuery(q);
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(vendorApiUrl(vendor, `/troubleshooting/whois?q=${encodeURIComponent(q)}`), { signal: ctrl.signal });
        const data = (await res.json().catch(() => ({}))) as WhoisResult & { error?: string };
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        setResult(data);
      } catch (err) {
        if ((err as Error).name === 'AbortError') return;
        setResult(null);
        setError(err instanceof Error ? err.message : 'Falha na consulta.');
      } finally {
        if (!ctrl.signal.aborted) setLoading(false);
      }
    },
    [vendor]
  );

  useEffect(() => {
    if (!initial) return;
    void lookup(initial);
    onConsumeInitial?.();
  }, [initial, lookup, onConsumeInitial]);

  const org = result ? (result.rdap?.organization ?? result.rdap?.name ?? result.asnOrg) : null;
  const abuse = result?.rdap?.contacts.find((c) => c.role === 'abuse' && c.email);
  const country = result?.country ?? result?.rdap?.country ?? null;

  return (
    <div className="space-y-4">
      <section className="glass-card p-4" aria-label="Consulta WHOIS">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void lookup(query);
          }}
          className="flex flex-wrap items-center gap-2"
        >
          <div className="relative flex-1 min-w-64">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-[var(--fw-text-subtle)]" aria-hidden="true" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Cole um IP ou domínio (ex.: 8.8.8.8, 2606:4700::1111 ou github.com)"
              aria-label="IP ou domínio para consultar"
              className={`${inputCls} pl-9 py-2.5 text-sm`}
              spellCheck={false}
              autoFocus
            />
          </div>
          <button type="submit" disabled={loading || !query.trim()} className="inline-flex items-center gap-1.5 px-4 py-2.5 text-xs font-semibold rounded-md bg-[var(--fw-accent-mid)] text-white hover:opacity-90 disabled:opacity-50">
            {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" /> : <Globe2 className="w-3.5 h-3.5" aria-hidden="true" />} Consultar
          </button>
        </form>
        <p className="mt-2 text-[11px] text-[var(--fw-text-muted)]">
          Mostra o dono do IP (RDAP e WHOIS), a rede e o ASN, o DNS reverso, se o IP está em listas de ameaça e se ele aparece nos seus logs. Só o IP consultado é enviado aos registros públicos
          (ARIN/RIPE/APNIC/LACNIC/AFRINIC); IPs privados não saem do servidor.
        </p>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {['8.8.8.8', '1.1.1.1', '208.67.222.222', 'github.com'].map((ex) => (
            <button key={ex} type="button" className={presetCls} onClick={() => void lookup(ex)}>
              {ex}
            </button>
          ))}
        </div>
      </section>

      {error && (
        <p role="alert" className="text-xs rounded-md px-3 py-2 bg-red-500/10 text-red-500 border border-red-500/30">
          {error}
        </p>
      )}

      {result && (
        <>
          <section className="glass-card p-4" aria-label="Resumo do IP">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <p className="eyebrow">{result.kind === 'domain' ? `Domínio ${result.query}` : 'Endereço IP'}</p>
                <h2 className="mt-1 text-2xl font-semibold font-mono text-[var(--fw-heading)]">{result.ip}</h2>
                <p className="mt-1 text-sm text-[var(--fw-text-body)]">
                  {country && (
                    <>
                      {flagEmoji(country)} {countryName(country)} ·{' '}
                    </>
                  )}
                  {org ?? 'Organização não identificada'}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="chip-pill">{result.scope === 'public' ? 'IP público' : result.scope === 'internal' ? 'IP privado / interno' : 'Multicast'}</span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard?.writeText(summaryText(result)).then(() => {
                      setCopied(true);
                      window.setTimeout(() => setCopied(false), 1500);
                    });
                  }}
                  className={`${presetCls} inline-flex items-center gap-1`}
                >
                  {copied ? <Check className="w-3 h-3" aria-hidden="true" /> : <Copy className="w-3 h-3" aria-hidden="true" />} {copied ? 'Copiado' : 'Copiar resumo'}
                </button>
              </div>
            </div>

            {result.resolved.length > 1 && (
              <p className="mt-2 text-[11px] text-[var(--fw-text-muted)]">
                O domínio resolve para {result.resolved.length} endereços:{' '}
                {result.resolved.slice(0, 8).map((a) => (
                  <button key={a} type="button" onClick={() => void lookup(a)} className="mr-2 font-mono text-[var(--fw-accent-mid)] hover:underline">
                    {a}
                  </button>
                ))}
              </p>
            )}

            {result.threats.length > 0 && (
              <p role="alert" className="mt-3 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs font-semibold text-red-500">
                Atenção: este IP consta em lista(s) de ameaça: {result.threats.map((t) => `${t.list} (${t.category})`).join(', ')}.
              </p>
            )}
            {result.scope !== 'public' && (
              <p className="mt-3 rounded-md bg-[var(--fw-surface-alt)] px-3 py-2 text-xs text-[var(--fw-text-body)]">
                É um endereço privado ou interno: não há registro público (WHOIS) para ele. Veja abaixo se ele aparece nos logs.
              </p>
            )}

            <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
              <Fact label="Organização" value={result.rdap?.organization ?? result.asnOrg} />
              <Fact label="ASN" value={result.asn ? `AS${result.asn}${result.asnOrg ? ` · ${result.asnOrg}` : ''}` : null} />
              <Fact label="Rede" value={result.rdap?.name} />
              <Fact label="CIDR" value={result.rdap?.cidr.join(', ')} mono />
              <Fact label="Faixa de IPs" value={result.rdap?.range} mono />
              <Fact label="Tipo" value={result.rdap?.type} />
              <Fact label="Registrado em" value={dateBr(result.rdap?.registeredAt ?? null)} />
              <Fact label="Última alteração" value={dateBr(result.rdap?.changedAt ?? null)} />
              <Fact label="DNS reverso (PTR)" value={result.reverseDns} mono />
              <Fact label="Identificador" value={result.rdap?.handle} mono />
              <Fact label="Contato de abuso" value={abuse?.email} mono />
              <Fact label="Fonte" value={result.rdap?.source} mono />
            </div>
            {result.rdap && result.rdap.remarks.length > 0 && <p className="mt-3 text-[11px] text-[var(--fw-text-muted)]">{result.rdap.remarks.join(' · ')}</p>}
            {result.rdapError && <p className="mt-3 text-[11px] text-amber-600">RDAP indisponível: {result.rdapError}</p>}
          </section>

          <div className="grid gap-4 lg:grid-cols-2">
            <section className="glass-card p-4" aria-label="Visto nos logs">
              <h3 className="eyebrow">Visto nos seus logs</h3>
              {result.seenInLogs ? (
                <>
                  <div className="mt-2 grid grid-cols-3 gap-2">
                    <Fact label="Eventos" value={fmt(result.seenInLogs.events)} />
                    <Fact label="Como origem" value={fmt(result.seenInLogs.asSource)} />
                    <Fact label="Como destino" value={fmt(result.seenInLogs.asDestination)} />
                  </div>
                  <p className="mt-2 text-xs text-[var(--fw-text-body)]">
                    {fmt(result.seenInLogs.blocked)} bloqueado(s) · primeiro em {result.seenInLogs.firstSeen ? new Date(result.seenInLogs.firstSeen).toLocaleString('pt-BR') : '—'} · último em{' '}
                    {result.seenInLogs.lastSeen ? new Date(result.seenInLogs.lastSeen).toLocaleString('pt-BR') : '—'}
                  </p>
                  {result.seenInLogs.topPorts.length > 0 && (
                    <p className="mt-1 text-xs text-[var(--fw-text-muted)]">
                      Portas mais usadas: {result.seenInLogs.topPorts.map((p) => `${p.port} (${fmt(p.count)})`).join(', ')}
                    </p>
                  )}
                  <p className="mt-1 text-[10px] text-[var(--fw-text-subtle)]">Conta só os eventos da janela em memória.</p>
                </>
              ) : (
                <p className="mt-2 text-xs text-[var(--fw-text-muted)]">Nenhum evento com este IP na janela de logs em memória.</p>
              )}
              <button type="button" onClick={() => onInvestigate(result.ip)} className="mt-3 inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--fw-accent-mid)] hover:underline">
                <Network className="w-3.5 h-3.5" aria-hidden="true" /> Investigar nos Logs
              </button>
            </section>

            <section className="glass-card p-4" aria-label="Contatos do registro">
              <h3 className="eyebrow">Contatos do registro</h3>
              {result.rdap && result.rdap.contacts.length > 0 ? (
                <ul className="mt-2 space-y-1.5 text-xs">
                  {[...result.rdap.contacts]
                    .sort((a, b) => (a.role === 'abuse' ? -1 : 0) - (b.role === 'abuse' ? -1 : 0))
                    .map((c, i) => (
                      <li key={`${c.role}-${i}`} className="flex flex-wrap items-baseline justify-between gap-2">
                        <span className="text-[var(--fw-text-muted)]">{ROLE_LABEL[c.role] ?? c.role}</span>
                        <span className="text-[var(--fw-heading)]">
                          {c.name}
                          {c.email && <span className="ml-2 font-mono text-[var(--fw-text-muted)]">{c.email}</span>}
                        </span>
                      </li>
                    ))}
                </ul>
              ) : (
                <p className="mt-2 text-xs text-[var(--fw-text-muted)]">Sem contatos no registro público.</p>
              )}
            </section>
          </div>

          {result.raw && (
            <details className="glass-card p-4">
              <summary className="cursor-pointer select-none text-xs font-semibold text-[var(--fw-accent-mid)]">WHOIS bruto ({result.rawServer})</summary>
              <pre className="mt-3 max-h-96 overflow-auto rounded-md bg-[var(--fw-bg-input)] p-3 text-[11px] leading-relaxed text-[var(--fw-text-body)] whitespace-pre-wrap">{result.raw}</pre>
            </details>
          )}
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Página
// ---------------------------------------------------------------------------

function DnsPanel({ vendor }: { vendor: FirewallVendor }) {
  const [name, setName] = useState('');
  const [type, setType] = useState('A');
  const [server, setServer] = useState('system');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DnsResult | null>(null);

  const run = async () => {
    const q = name.trim();
    if (!q) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(vendorApiUrl(vendor, `/troubleshooting/dns?q=${encodeURIComponent(q)}&type=${type}&server=${server}`));
      const data = (await res.json().catch(() => ({}))) as DnsResult & { error?: string };
      if (!res.ok) {
        setResult(null);
        setError(data.error || `HTTP ${res.status}`);
      } else setResult(data);
    } catch {
      setError('Falha ao consultar o DNS.');
    } finally {
      setLoading(false);
    }
  };

  const ok = result?.status === 'NOERROR';
  return (
    <div className="space-y-4">
      <section className="glass-card p-4" aria-label="Consulta DNS">
        <h3 className="eyebrow">dig / nslookup</h3>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void run();
          }}
          className="mt-2 flex flex-wrap items-center gap-2"
        >
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Domínio ou IP (ex.: github.com, 8.8.8.8)" aria-label="Domínio ou IP" className={`${inputCls} flex-1 min-w-64 py-2.5 text-sm`} spellCheck={false} />
          <select value={type} onChange={(e) => setType(e.target.value)} aria-label="Tipo de registro" className={`${inputCls} w-auto py-2.5 text-sm`}>
            {DNS_RECORD_TYPES.map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
            <option value="ALL">Todos</option>
          </select>
          <select value={server} onChange={(e) => setServer(e.target.value)} aria-label="Servidor DNS" className={`${inputCls} w-auto py-2.5 text-sm`}>
            {Object.entries(DNS_SERVER_PRESETS).map(([k, v]) => (
              <option key={k} value={k}>{v.label}</option>
            ))}
          </select>
          <button type="submit" disabled={loading || !name.trim()} className="inline-flex items-center gap-1.5 px-4 py-2.5 text-xs font-semibold rounded-md bg-[var(--fw-accent-mid)] text-white hover:opacity-90 disabled:opacity-50">
            {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" /> : <Search className="w-3.5 h-3.5" aria-hidden="true" />} Consultar
          </button>
        </form>
        <p className="mt-2 text-[11px] text-[var(--fw-text-muted)]">Digite um IP para a consulta reversa (PTR). Compare resolvedores para achar problemas de propagação ou DNS dividido.</p>
      </section>
      {error && <p role="alert" className="text-xs text-red-500">{error}</p>}
      {result && (
        <section className="glass-card p-4" aria-label="Resultado DNS">
          <div className="flex flex-wrap gap-2">
            <span className="chip-pill" style={{ color: ok ? '#34d399' : '#f43f5e' }}>{result.status}</span>
            <span className="chip-pill">servidor {result.server}</span>
            <span className="chip-pill tabular-nums">{result.ms} ms</span>
            <span className="chip-pill">{result.answers.length} registro(s)</span>
          </div>
          {result.answers.length > 0 ? (
            <table className="mt-3 w-full text-xs">
              <thead>
                <tr className="text-left text-[var(--fw-text-muted)]">
                  <th className="py-1 pr-3 w-20">Tipo</th>
                  <th className="py-1">Valor</th>
                </tr>
              </thead>
              <tbody>
                {result.answers.map((a, i) => (
                  <tr key={`${a.type}-${i}`} className="border-t border-[var(--fw-border)]">
                    <td className="py-1.5 pr-3"><span className="chip-pill">{a.type}</span></td>
                    <td className="py-1.5 font-mono break-all">{a.data}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="mt-3 text-xs text-[var(--fw-text-muted)]">Sem registros para este tipo.</p>
          )}
        </section>
      )}
    </div>
  );
}

export function TroubleshootingView({ vendor, initialWhois, onConsumeInitialWhois, onInvestigate }: Props) {
  const [tab, setTab] = useState<'whois' | 'ports' | 'dns'>(initialWhois ? 'whois' : 'whois');
  useEffect(() => {
    if (initialWhois) setTab('whois');
  }, [initialWhois]);
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <span className="grid place-items-center w-10 h-10 rounded-lg bg-[#232F3E] text-[#FF9900] shrink-0" aria-hidden="true">
            <Wrench className="w-5 h-5" />
          </span>
          <div>
            <h2 className="text-base font-bold text-[var(--fw-heading)] leading-tight">Troubleshooting</h2>
            <p className="text-[11px] text-[var(--fw-text-muted)]">Descubra quem é um IP e teste portas e ping a partir do servidor.</p>
          </div>
        </div>
        <div className="flex items-center gap-1 p-1 bg-[var(--fw-surface-alt)] rounded-md" role="tablist" aria-label="Ferramentas">
          <button type="button" role="tab" aria-selected={tab === 'whois'} onClick={() => setTab('whois')} className={segment(tab === 'whois')}>
            WHOIS / IP
          </button>
          <button type="button" role="tab" aria-selected={tab === 'ports'} onClick={() => setTab('ports')} className={segment(tab === 'ports')}>
            Portas e ping
          </button>
          <button type="button" role="tab" aria-selected={tab === 'dns'} onClick={() => setTab('dns')} className={segment(tab === 'dns')}>
            DNS (dig)
          </button>
        </div>
      </div>
      {tab === 'whois' ? (
        <WhoisPanel vendor={vendor} initial={initialWhois} onConsumeInitial={onConsumeInitialWhois} onInvestigate={onInvestigate} />
      ) : tab === 'dns' ? (
        <DnsPanel vendor={vendor} />
      ) : (
        <PortTester vendor={vendor} />
      )}
    </div>
  );
}
