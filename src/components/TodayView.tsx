import { useEffect, useMemo, useState } from 'react';
import { Bot, CheckCircle2, Search, ShieldAlert, Sparkles, Sun } from 'lucide-react';
import type { AlertRecord, AuditOverview, BehaviorReport, FirewallVendor, OverviewAlert } from '../types.ts';
import { vendorApiUrl } from '../utils/vendorApi.ts';
import { countryName, flagEmoji } from '../utils/countryNames.ts';
import { AskPanel, PillTabs } from './BrainViews.tsx';
import { trafficExposure } from '../utils/behaviorSignals.ts';
import { computePosture, GRADE_LABEL, POSTURE_COLOR } from '../utils/posture.ts';

interface TodayViewProps {
  vendor: FirewallVendor;
  overview: AuditOverview | null;
  username: string | null;
  refreshToken: number;
  onInvestigate: (query: string) => void;
  onAskAi: (prompt: string) => void;
  onNavigate: (section: 'behavior' | 'overview' | 'syslogs') => void;
}

const fmt = (n: number) => n.toLocaleString('pt-BR');
const CATEGORY_LABEL: Record<string, string> = {
  bandwidth: 'Banda',
  'link-down': 'Link',
  'traffic-volume': 'Volume',
  anomaly: 'Anomalia',
  ips: 'IPS',
  malware: 'Malware',
  'critical-log': 'Log crítico',
  'suspicious-traffic': 'Suspeito',
  vpn: 'VPN',
  license: 'Licença',
  resource: 'Recurso',
  collector: 'Coletor',
  'config-change': 'Config',
  auth: 'Login',
};
const THREAT_TAG: Record<string, string> = { blacklist: 'Blacklist', botnet: 'Botnet', tor: 'Tor' };

type TimelineItem = (OverviewAlert | AlertRecord) & { when: string; resolved: boolean };

function greeting(): string {
  const h = new Date().getHours();
  return h < 5 ? 'Boa madrugada' : h < 12 ? 'Bom dia' : h < 18 ? 'Boa tarde' : 'Boa noite';
}

function initials(ip: string): string {
  const parts = ip.split(/[.:]/).filter(Boolean);
  return (parts[0]?.slice(-2) ?? '?').toUpperCase();
}

function whenLabel(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const today = new Date();
  const sameDay = d.toDateString() === today.toDateString();
  return sameDay ? d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' }) : d.toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
}

/** Tela "Hoje": o resumo do dia, pendências, ameaças e a linha do tempo de incidentes. */
export function TodayView({ vendor, overview, username, refreshToken, onInvestigate, onAskAi, onNavigate }: TodayViewProps) {
  const [report, setReport] = useState<BehaviorReport | null>(null);
  const [reportFailed, setReportFailed] = useState(false);
  const [alerts, setAlerts] = useState<{ active: OverviewAlert[]; history: AlertRecord[] } | null>(null);
  const [filter, setFilter] = useState<string>('all');
  const [question, setQuestion] = useState('');

  useEffect(() => {
    const ctrl = new AbortController();
    let busy = false;
    const load = () => {
      if (document.hidden) return;
      if (!busy) {
        busy = true;
        fetch(vendorApiUrl(vendor, '/behavior?minutes=1440'), { signal: ctrl.signal })
          .then((r) => (r.ok ? r.json() : null))
          .then((d) => {
            if (d) setReport(d as BehaviorReport);
            else setReportFailed(true);
          })
          .catch((err) => {
            if ((err as Error).name !== 'AbortError') setReportFailed(true);
          })
          .finally(() => {
            busy = false;
          });
      }
      fetch(vendorApiUrl(vendor, '/alerts?limit=60'), { signal: ctrl.signal })
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => d && setAlerts(d as { active: OverviewAlert[]; history: AlertRecord[] }))
        .catch(() => undefined);
    };
    load();
    const id = window.setInterval(load, 60_000);
    return () => {
      ctrl.abort();
      window.clearInterval(id);
    };
  }, [vendor, refreshToken]);

  const active = alerts?.active ?? overview?.alerts ?? [];
  const timeline = useMemo<TimelineItem[]>(() => {
    const items: TimelineItem[] = [
      ...active.map((a) => ({ ...a, when: a.lastSeenAt || a.firstSeenAt || new Date().toISOString(), resolved: false })),
      ...(alerts?.history ?? []).map((a) => ({ ...a, when: a.resolvedAt || a.lastDetectedAt || a.firstSeenAt, resolved: true })),
    ];
    return items.sort((a, b) => b.when.localeCompare(a.when));
  }, [active, alerts]);

  const categories = useMemo(() => {
    const m = new Map<string, number>();
    for (const t of timeline) m.set(t.category, (m.get(t.category) ?? 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
  }, [timeline]);
  const shown = filter === 'all' ? timeline : timeline.filter((t) => t.category === filter);

  const t = report?.totals;
  const critical = active.filter((a) => a.severity === 'critical').length;
  const hourly = overview?.hourlyLogVolume ?? [];
  const peak = hourly.reduce<(typeof hourly)[number] | null>((best, h) => (!best || h.total > best.total ? h : best), null);
  const maxHour = Math.max(1, ...hourly.map((h) => h.total));
  const exposure = trafficExposure(report);
  const posture = useMemo(() => computePosture(overview), [overview]);
  const postureKnown = posture.grade !== 'unknown';
  const newThreats = report?.threats ?? [];

  const summary = [
    `${fmt(active.length)} ${active.length === 1 ? 'alerta aberto' : 'alertas abertos'}${critical ? ` (${critical} crítico${critical > 1 ? 's' : ''})` : ''}`,
    t ? `${fmt(t.blocked)} bloqueios nas últimas 24 h` : null,
    `${fmt(newThreats.length)} IPs em listas de ameaça`,
  ]
    .filter(Boolean)
    .join(' · ');

  const context = [
    `Site: ${overview?.activeSite?.name ?? '-'} (${vendor})`,
    `Alertas abertos: ${active.map((a) => `[${a.severity}] ${a.title}`).slice(0, 10).join('; ') || 'nenhum'}`,
    t ? `24 h: ${fmt(t.connections)} conexões externas, ${fmt(t.blocked)} bloqueadas, ${fmt(t.threatConnections)} com ameaça, exposição do tráfego ${exposure.level.toLowerCase()}` : '',
    postureKnown ? `Nota de segurança: ${posture.score}/100 (${GRADE_LABEL[posture.grade]}; 100 é o melhor)` : '',
    `IPs em ameaça: ${newThreats.slice(0, 8).map((i) => `${i.ip} ${i.threats.join('/')}`).join(', ') || 'nenhum'}`,
    peak ? `Pico de logs: ${peak.hourLabel} (${peak.total})` : '',
  ]
    .filter(Boolean)
    .join('\n');

  const suggestions = [
    active.length ? 'O que devo resolver primeiro hoje?' : 'Está tudo bem com a rede hoje?',
    newThreats.length ? 'Esses IPs em listas de ameaça representam risco real?' : 'Quais destinos externos são incomuns?',
    'Monte um resumo executivo do dia para a diretoria.',
    peak ? `O que explica o pico das ${peak.hourLabel}?` : 'Quando foi o horário de maior tráfego?',
  ];

  const ask = (q: string) => q.trim() && onAskAi(`${q.trim()}\n\nContexto do dia:\n${context}`);

  return (
    <div className="space-y-5">
      <header className="glass-card overflow-hidden p-5 sm:p-6" style={{ ['--glow' as string]: POSTURE_COLOR[posture.grade] }}>
        <p className="eyebrow inline-flex items-center gap-1.5">
          <Sun size={12} /> Hoje
        </p>
        <h1 className="mt-1 text-3xl sm:text-4xl font-bold tracking-tight text-[var(--fw-heading)]">
          {greeting()}
          {username ? <span className="text-[var(--fw-accent-mid)]">, {username}</span> : null}
        </h1>
        <p className="mt-1 text-sm text-[var(--fw-text-muted)] first-letter:uppercase">
          {new Date().toLocaleDateString('pt-BR', { weekday: 'long', day: 'numeric', month: 'long' })}. {summary}.
        </p>

        <form
          className="mt-4 flex gap-2 rounded-xl border border-[var(--fw-border)] bg-[var(--fw-surface)]/70 p-2 backdrop-blur"
          onSubmit={(e) => {
            e.preventDefault();
            ask(question);
          }}
        >
          <Bot className="ml-1 mt-2 h-4 w-4 shrink-0 text-[var(--fw-accent-mid)]" aria-hidden="true" />
          <input
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="O que você quer saber da sua rede hoje?"
            aria-label="Pergunta para a IA"
            className="min-w-0 flex-1 bg-transparent text-sm outline-none"
          />
          <button type="submit" disabled={!question.trim()} className="rounded-lg bg-[var(--fw-accent)] px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-40">
            Perguntar
          </button>
        </form>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {suggestions.map((s) => (
            <button key={s} type="button" onClick={() => ask(s)} className="chip-pill hover:text-[var(--fw-heading)]">
              <Sparkles size={11} /> {s}
            </button>
          ))}
        </div>
      </header>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {[
          { label: 'Alertas abertos', value: active.length, hint: critical ? `${critical} críticos` : 'nenhum crítico', color: critical ? '#f87171' : '#34d399', go: 'overview' as const },
          { label: 'Bloqueios (24 h)', value: t?.blocked ?? 0, hint: t && t.connections ? `${Math.round((t.blocked / t.connections) * 100)}% das conexões externas` : '—', color: '#fbbf24', go: 'behavior' as const, pending: !report },
          { label: 'IPs em ameaça', value: newThreats.length, hint: 'blacklist, botnet ou Tor', color: newThreats.length ? '#f87171' : '#34d399', go: 'behavior' as const, pending: !report },
          { label: 'Nota de segurança', value: posture.score, hint: `${GRADE_LABEL[posture.grade]} · de 100`, color: POSTURE_COLOR[posture.grade], go: 'overview' as const, pending: !postureKnown, pendingHint: overview ? 'sem dados' : 'calculando…' },
        ].map((k) => ('pending' in k && k.pending ? { ...k, color: 'var(--fw-text-faint)', hint: 'pendingHint' in k && k.pendingHint ? k.pendingHint : reportFailed ? 'indisponível agora' : 'calculando…' } : k)).map((k) => (
          <button key={k.label} type="button" onClick={() => onNavigate(k.go)} className="glass-card overflow-hidden p-3 text-left transition-transform hover:-translate-y-0.5" style={{ ['--glow' as string]: k.color }}>
            <p className="eyebrow">{k.label}</p>
            <p className="mt-1 text-2xl font-semibold tabular-nums" style={{ color: k.color }}>
              {'pending' in k && k.pending ? '…' : fmt(k.value)}
            </p>
            <p className="text-[11px] text-[var(--fw-text-subtle)]">{k.hint}</p>
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_300px] gap-4 items-start">
        <div className="space-y-4 min-w-0">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <section className="glass-card p-4" aria-label="Pendências">
              <h2 className="text-sm font-semibold text-[var(--fw-heading)] inline-flex items-center gap-2">
                <ShieldAlert size={15} /> Pendências em aberto
              </h2>
              {active.length === 0 ? (
                <p className="mt-6 mb-4 flex items-center justify-center gap-2 text-xs text-emerald-500">
                  <CheckCircle2 size={15} /> Nada pendente. Bom trabalho.
                </p>
              ) : (
                <ul className="mt-2 divide-y divide-[var(--fw-border)]">
                  {active.slice(0, 7).map((a) => (
                    <li key={a.key ?? a.id} className="flex items-start gap-2 py-2">
                      <span className={`mt-1 h-2 w-2 shrink-0 rounded-full ${a.severity === 'critical' ? 'bg-red-500 shadow-[0_0_6px_#ef4444]' : 'bg-amber-400'}`} />
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-xs font-semibold text-[var(--fw-heading)]">{a.title}</p>
                        <p className="truncate text-[11px] text-[var(--fw-text-muted)]">{a.description}</p>
                      </div>
                      {a.syslogFilterQuery && (
                        <button type="button" title="Investigar nos eventos" onClick={() => onInvestigate(a.syslogFilterQuery!)} className="rounded p-1 text-[var(--fw-text-muted)] hover:text-[var(--fw-heading)]">
                          <Search size={13} />
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="glass-card p-4" aria-label="Volume de logs por hora">
              <h2 className="text-sm font-semibold text-[var(--fw-heading)]">Ritmo do dia</h2>
              <p className="text-[11px] text-[var(--fw-text-subtle)]">{peak ? `Pico às ${peak.hourLabel} · ${fmt(peak.total)} eventos` : 'Sem volume registrado'}</p>
              <div className="mt-3 flex h-28 items-end gap-[3px]" role="img" aria-label="Barras de volume por hora, com bloqueios em vermelho">
                {hourly.map((h) => (
                  <div key={h.hourLabel} className="group relative flex flex-1 flex-col justify-end" style={{ height: '100%' }} title={`${h.hourLabel}: ${fmt(h.total)} eventos, ${fmt(h.blocked)} bloqueados`}>
                    <div className="rounded-t-sm bg-[var(--fw-accent-mid)]/70 transition-all group-hover:bg-[var(--fw-accent-mid)]" style={{ height: `${(Math.max(0, h.total - h.blocked) / maxHour) * 100}%` }} />
                    <div className="bg-red-500/80" style={{ height: `${(h.blocked / maxHour) * 100}%` }} />
                  </div>
                ))}
              </div>
              <div className="mt-1 flex justify-between text-[10px] text-[var(--fw-text-subtle)] font-mono">
                <span>{hourly[0]?.hourLabel}</span>
                <span>{hourly[hourly.length - 1]?.hourLabel}</span>
              </div>
            </section>
          </div>

          {newThreats.length > 0 && (
            <section aria-label="Ameaças do dia">
              <h2 className="mb-2 text-sm font-semibold text-[var(--fw-heading)]">IPs em listas de ameaça (24 h)</h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                {newThreats.slice(0, 9).map((ip) => (
                  <button key={ip.ip} type="button" onClick={() => onInvestigate(ip.ip)} className="glass-card p-3 text-left transition-transform hover:-translate-y-0.5" style={{ ['--glow' as string]: '#f87171' }}>
                    <div className="flex items-center gap-2">
                      <span className="grid h-8 w-8 place-items-center rounded-full bg-red-500/15 text-[11px] font-bold text-red-400">{initials(ip.ip)}</span>
                      <div className="min-w-0">
                        <p className="truncate font-mono text-xs font-semibold text-[var(--fw-heading)]">{ip.ip}</p>
                        <p className="truncate text-[11px] text-[var(--fw-text-muted)]">
                          {ip.country ? `${flagEmoji(ip.country)} ${countryName(ip.country)}` : 'sem país'}
                          {ip.asnOrg ? ` · ${ip.asnOrg}` : ''}
                        </p>
                      </div>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-1">
                      {ip.categories.map((c) => (
                        <span key={c} className="rounded-full bg-red-500/15 px-2 py-0.5 text-[10px] font-semibold text-red-400">
                          {THREAT_TAG[c] ?? c}
                        </span>
                      ))}
                      <span className="rounded-full bg-[var(--fw-surface-alt)] px-2 py-0.5 text-[10px] text-[var(--fw-text-muted)]">{fmt(ip.connections)} conexões</span>
                      {ip.blocked > 0 && <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] text-amber-500">{fmt(ip.blocked)} bloqueadas</span>}
                    </div>
                  </button>
                ))}
              </div>
            </section>
          )}

          <section className="glass-card p-4" aria-label="Linha do tempo de incidentes">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-[var(--fw-heading)]">Linha do tempo de incidentes</h2>
                <p className="text-[11px] text-[var(--fw-text-subtle)]">{fmt(timeline.length)} registros, do mais recente ao mais antigo.</p>
              </div>
              <PillTabs
                label="Filtrar por categoria"
                value={filter}
                onChange={setFilter}
                tabs={[{ id: 'all', label: `Todas · ${timeline.length}` }, ...categories.map(([c, n]) => ({ id: c, label: `${CATEGORY_LABEL[c] ?? c} · ${n}` }))]}
              />
            </div>
            {shown.length === 0 ? (
              <p className="py-10 text-center text-xs text-[var(--fw-text-muted)]">Nenhum incidente registrado.</p>
            ) : (
              <ol className="relative mt-4 ml-2 border-l border-[var(--fw-border)]">
                {shown.slice(0, 40).map((it, i) => {
                  const color = it.resolved ? '#34d399' : it.severity === 'critical' ? '#f87171' : '#fbbf24';
                  return (
                    <li key={`${it.key ?? it.id}-${i}`} className="brain-pop relative pb-4 pl-5" style={{ animationDelay: `${Math.min(i, 15) * 30}ms` }}>
                      <span className="absolute -left-[5px] top-1.5 h-2.5 w-2.5 rounded-full border-2 border-[var(--fw-surface)]" style={{ background: color, boxShadow: `0 0 8px ${color}` }} />
                      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
                        <span className="font-mono text-[11px] text-[var(--fw-text-subtle)]">{whenLabel(it.when)}</span>
                        <span className="text-xs font-semibold text-[var(--fw-heading)]">{it.title}</span>
                      </div>
                      <p className="mt-0.5 text-[11px] text-[var(--fw-text-muted)]">{it.description}</p>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1">
                        <span className="rounded-full px-2 py-0.5 text-[10px] font-semibold" style={{ background: `color-mix(in srgb, ${color} 16%, transparent)`, color }}>
                          {it.resolved ? 'Resolvido' : it.status === 'acknowledged' ? 'Reconhecido' : it.severity === 'critical' ? 'Crítico' : 'Atenção'}
                        </span>
                        <span className="rounded-full bg-[var(--fw-surface-alt)] px-2 py-0.5 text-[10px] text-[var(--fw-text-muted)]">{CATEGORY_LABEL[it.category] ?? it.category}</span>
                        {it.sourceIp && <span className="rounded-full bg-[var(--fw-surface-alt)] px-2 py-0.5 font-mono text-[10px] text-[var(--fw-text-muted)]">{it.sourceIp}</span>}
                        {it.syslogFilterQuery && (
                          <button type="button" onClick={() => onInvestigate(it.syslogFilterQuery!)} className="ml-1 text-[10px] font-semibold text-[var(--fw-accent-mid)] hover:underline">
                            Investigar
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => onAskAi(it.aiPrompt || `Explique este incidente e o que devo fazer: ${it.title}. ${it.description}`)}
                          className="ml-1 text-[10px] font-semibold text-[var(--fw-accent-mid)] hover:underline"
                        >
                          Perguntar à IA
                        </button>
                      </div>
                    </li>
                  );
                })}
              </ol>
            )}
          </section>
        </div>

        <aside className="space-y-4 xl:sticky xl:top-4">
          <AskPanel title="Agente do dia" context={context} questions={suggestions.slice(0, 3)} onAsk={onAskAi} />
          {report && report.countries.length > 0 && (
            <section className="glass-card p-3 text-xs" aria-label="Destinos do dia">
              <p className="eyebrow">Destinos do dia</p>
              <ul className="mt-2 space-y-1.5">
                {report.countries.slice(0, 6).map((c) => (
                  <li key={c.code} className="flex items-center justify-between gap-2">
                    <span className="truncate text-[var(--fw-text-muted)]">
                      {flagEmoji(c.code)} {countryName(c.code)}
                    </span>
                    <span className="font-mono tabular-nums text-[var(--fw-heading)]">{fmt(c.connections)}</span>
                  </li>
                ))}
              </ul>
              <button type="button" onClick={() => onNavigate('behavior')} className="mt-3 w-full rounded-md border border-[var(--fw-border)] py-1.5 font-semibold text-[var(--fw-accent-mid)] hover:border-[var(--fw-accent)]">
                Abrir no Behavior
              </button>
            </section>
          )}
        </aside>
      </div>
    </div>
  );
}
