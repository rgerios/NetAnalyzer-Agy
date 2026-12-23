import { useEffect, useMemo, useState } from 'react';
import { ArrowRight, CheckCircle2, FileDown } from 'lucide-react';
import type { ReportBranding } from '../../shared/branding.ts';
import type { ActiveSection, AuditOverview, BehaviorReport, FirewallVendor } from '../types.ts';
import { countryName, flagEmoji } from '../utils/countryNames.ts';
import { buildExecutiveSummary, toExecutiveEnv, type ExecutiveEnv } from '../utils/executive.ts';
import { GRADE_LABEL, SEVERITY_LABEL, type FindingSeverity, type PostureGrade } from '../utils/posture.ts';
import { vendorApiUrl } from '../utils/vendorApi.ts';
import { VENDOR_THEMES } from '../utils/vendorTheme.ts';

interface ExecutiveViewProps {
  vendors: FirewallVendor[];
  refreshToken: number;
  canConfigure: boolean;
  onOpen: (vendor: FirewallVendor, section: ActiveSection) => void;
}

interface EnvData {
  overview: AuditOverview | null;
  behavior: BehaviorReport | null;
  branding: ReportBranding | null;
  overviewDone: boolean;
  trafficDone: boolean;
}

const EMPTY: EnvData = { overview: null, behavior: null, branding: null, overviewDone: false, trafficDone: false };
const INCLUDE_KEY = 'fwaudit:executive-include';
const REFRESH_MS = 5 * 60_000;
const fmt = (n: number) => n.toLocaleString('pt-BR');

/** Texto e traço legíveis nos dois temas. */
const GRADE_CLASS: Record<PostureGrade, string> = {
  good: 'text-emerald-800',
  attention: 'text-amber-800',
  critical: 'text-red-700',
  unknown: 'text-[var(--fw-text-muted)]',
};
const SEVERITY_CLASS: Record<FindingSeverity, string> = {
  critical: 'bg-red-100 text-red-800 border-red-200',
  high: 'bg-orange-100 text-orange-800 border-orange-200',
  medium: 'bg-amber-100 text-amber-800 border-amber-200',
  low: 'bg-slate-100 text-slate-700 border-slate-200',
};

function readIncluded(): Partial<Record<FirewallVendor, boolean>> {
  try {
    const parsed = JSON.parse(localStorage.getItem(INCLUDE_KEY) ?? '{}') as unknown;
    return parsed && typeof parsed === 'object' ? (parsed as Partial<Record<FirewallVendor, boolean>>) : {};
  } catch {
    return {};
  }
}

function EnvCard({ env }: { env: ExecutiveEnv }) {
  const { posture } = env;
  const top = [...posture.findings].sort((a, b) => b.penalty - a.penalty).slice(0, 3);
  const grade = GRADE_CLASS[posture.grade];
  return (
    <section className="min-w-0 flex-1 basis-72 rounded-xl border border-[var(--fw-border)] bg-white p-5" aria-label={VENDOR_THEMES[env.vendor].label}>
      <h2 className="text-base font-semibold text-[var(--fw-heading)]">{VENDOR_THEMES[env.vendor].label}</h2>
      <p className="truncate text-sm text-[var(--fw-text-muted)]">
        {env.siteName}
        {env.siteCount > 1 && ` (1 de ${env.siteCount} localidades)`}
      </p>
      <div className="mt-4 flex items-baseline justify-between gap-3">
        <p>
          <span className={`text-5xl font-bold tabular-nums ${grade}`}>{env.hasData ? posture.score : '–'}</span>
          <span className="ml-2 text-sm text-[var(--fw-text-muted)]">de 100</span>
        </p>
        <p className={`text-lg font-semibold ${grade}`}>{GRADE_LABEL[posture.grade]}</p>
      </div>
      {env.sample && <p className="mt-3 text-sm font-medium text-amber-800">Dados de exemplo, não são do cliente.</p>}
      {env.partial && !env.sample && <p className="mt-3 text-sm font-medium text-amber-800">Nota parcial: as regras do firewall não foram lidas.</p>}
      {top.length > 0 ? (
        <>
          <p className="mt-4 text-sm text-[var(--fw-text-muted)]">O que mais pesa na nota</p>
          <ul className="mt-1 space-y-1 text-sm">
            {top.map((f) => (
              <li key={f.id} className="flex justify-between gap-3">
                <span className="min-w-0 text-[var(--fw-text-body)]">{f.title}</span>
                <span className="shrink-0 tabular-nums text-[var(--fw-text-muted)]">−{f.penalty}</span>
              </li>
            ))}
          </ul>
        </>
      ) : (
        env.hasData && <p className="mt-4 text-sm text-[var(--fw-text-muted)]">Nenhum problema encontrado.</p>
      )}
    </section>
  );
}

/** Resumo para gestor: situação, o que foi bloqueado e o que pede ação, somando os ambientes escolhidos. */
export function ExecutiveView({ vendors, refreshToken, canConfigure, onOpen }: ExecutiveViewProps) {
  const [data, setData] = useState<Partial<Record<FirewallVendor, EnvData>>>({});
  const [included, setIncluded] = useState(readIncluded);
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState(false);
  const vendorKey = vendors.join(',');

  useEffect(() => {
    const ctrl = new AbortController();
    const list = vendorKey.split(',').filter(Boolean) as FirewallVendor[];
    const get = async <T,>(v: FirewallVendor, path: string): Promise<T | null> => {
      try {
        const r = await fetch(vendorApiUrl(v, path), { signal: ctrl.signal });
        return r.ok ? ((await r.json()) as T) : null;
      } catch {
        return null;
      }
    };
    const patch = (v: FirewallVendor, p: Partial<EnvData>) => {
      if (!ctrl.signal.aborted) setData((d) => ({ ...d, [v]: { ...(d[v] ?? EMPTY), ...p } }));
    };
    const load = () => {
      if (document.hidden) return;
      for (const v of list) {
        // Falha pontual na atualização mantém o último dado bom na tela
        void get<AuditOverview>(v, '/overview').then((o) => {
          patch(v, o ? { overview: o, overviewDone: true } : { overviewDone: true });
          if (o && !ctrl.signal.aborted) setUpdatedAt(new Date());
        });
        void get<BehaviorReport>(v, '/behavior?minutes=1440').then((b) => patch(v, b ? { behavior: b, trafficDone: true } : { trafficDone: true }));
        void get<ReportBranding>(v, '/branding').then((b) => b && patch(v, { branding: b }));
      }
    };
    load();
    const id = window.setInterval(load, REFRESH_MS);
    return () => {
      ctrl.abort();
      window.clearInterval(id);
    };
  }, [vendorKey, refreshToken]);

  const all = useMemo(
    () =>
      vendors.flatMap((v) => {
        const d = data[v];
        return d?.overview ? [toExecutiveEnv(v, d.overview, d.behavior)] : [];
      }),
    [vendors, data]
  );
  const isIncluded = (e: ExecutiveEnv) => included[e.vendor] ?? (e.hasData && !e.sample);
  const envs = all.filter(isIncluded);
  const summary = buildExecutiveSummary(envs);
  const branding = envs.map((e) => data[e.vendor]?.branding).find((b) => b && (b.clientName || b.logoDataUri)) ?? null;

  const pending = vendors.filter((v) => !data[v]?.overviewDone);
  const failed = vendors.filter((v) => data[v]?.overviewDone && !data[v]?.overview);
  const trafficPending = summary.missingTraffic.filter((v) => !data[v]?.trafficDone);
  const trafficFailed = summary.missingTraffic.filter((v) => data[v]?.trafficDone);
  const labels = (list: FirewallVendor[]) => list.map((v) => VENDOR_THEMES[v].label).join(' e ');
  const ready = pending.length === 0 && trafficPending.length === 0 && envs.length > 0;
  const noTraffic = summary.missingTraffic.length === envs.length;

  const toggle = (e: ExecutiveEnv) => {
    const next = { ...included, [e.vendor]: !isIncluded(e) };
    setIncluded(next);
    try {
      localStorage.setItem(INCLUDE_KEY, JSON.stringify(next));
    } catch {
      // sem armazenamento, vale só para esta visita
    }
  };

  const download = async () => {
    setExporting(true);
    setExportError(false);
    try {
      const { exportExecutivePdf } = await import('../utils/exportExecutivePdf.ts');
      await exportExecutivePdf(envs, summary, branding);
    } catch {
      setExportError(true);
    } finally {
      setExporting(false);
    }
  };

  const maxHour = Math.max(1, ...summary.hourly.map((h) => h.blocked));
  const maxCountry = Math.max(1, ...summary.countries.map((c) => c.blocked));

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex min-w-0 items-center gap-4">
          {branding?.logoDataUri && <img src={branding.logoDataUri} alt={branding.clientName || 'Logo do cliente'} className="h-14 max-w-40 rounded-md bg-[#ffffff] object-contain p-1" />}
          <div className="min-w-0">
            <h1 className="text-2xl font-bold text-[var(--fw-heading)]">Resumo executivo{branding?.clientName ? `: ${branding.clientName}` : ''}</h1>
            <p className="text-sm text-[var(--fw-text-muted)]">
              Últimas 24 horas
              {updatedAt && `, atualizado às ${updatedAt.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' })}`}
            </p>
          </div>
        </div>
        <div className="text-right">
          <button
            type="button"
            onClick={() => void download()}
            disabled={!ready || exporting}
            className="inline-flex items-center gap-2 rounded-md bg-[var(--fw-accent)] px-4 py-2 text-sm font-semibold text-white hover:bg-[var(--fw-accent-hover)] disabled:opacity-50"
          >
            <FileDown className="h-4 w-4" aria-hidden="true" /> {exporting ? 'Gerando…' : 'Baixar PDF'}
          </button>
          {exportError && (
            <p role="alert" className="mt-1 text-sm text-red-700">
              Não foi possível gerar o PDF. Tente de novo.
            </p>
          )}
        </div>
      </header>

      {all.length > 1 && (
        <fieldset className="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm text-[var(--fw-text-body)]">
          <legend className="float-left mr-5 text-[var(--fw-text-muted)]">Ambientes no resumo</legend>
          {all.map((e) => (
            <label key={e.vendor} className="inline-flex cursor-pointer items-center gap-2">
              <input type="checkbox" checked={isIncluded(e)} onChange={() => toggle(e)} className="h-4 w-4 accent-[var(--fw-accent)]" />
              {VENDOR_THEMES[e.vendor].label}
              {e.sample ? ' (dados de exemplo)' : !e.hasData ? ' (sem dados)' : ''}
            </label>
          ))}
        </fieldset>
      )}

      {failed.length > 0 && (
        <p role="alert" className="text-sm text-red-700">
          Não foi possível carregar {labels(failed)}. O resumo abaixo não inclui esse ambiente.
        </p>
      )}

      {envs.length === 0 ? (
        <p className="rounded-xl border border-[var(--fw-border)] bg-white p-8 text-center text-sm text-[var(--fw-text-muted)]" role="status">
          {pending.length > 0 ? 'Carregando os ambientes…' : 'Nenhum ambiente incluído. Marque acima quais devem entrar no resumo.'}
        </p>
      ) : (
        <>
          <p className="text-xl font-semibold text-[var(--fw-heading)]" role="status">
            {pending.length > 0 ? `Carregando ${labels(pending)}…` : summary.headline}
          </p>

          <div className="flex flex-wrap gap-4">
            {envs.map((e) => (
              <EnvCard key={e.vendor} env={e} />
            ))}
          </div>

          <section className="rounded-xl border border-[var(--fw-border)] bg-white p-5" aria-label="O que foi bloqueado">
            <dl className="grid grid-cols-1 gap-5 sm:grid-cols-3">
              {[
                ['Conexões bloqueadas', noTraffic ? '–' : fmt(summary.blocked)],
                ['De um total de', noTraffic ? '–' : `${fmt(summary.connections)} conexões`],
                ['Hora com mais bloqueios', summary.peak?.hourLabel ?? '–'],
              ].map(([label, value]) => (
                <div key={label}>
                  <dt className="text-sm text-[var(--fw-text-muted)]">{label}</dt>
                  <dd className="text-2xl font-bold tabular-nums text-[var(--fw-heading)]">{value}</dd>
                </div>
              ))}
            </dl>
            {trafficPending.length > 0 && <p className="mt-2 text-sm text-[var(--fw-text-muted)]">Somando o tráfego de {labels(trafficPending)}…</p>}
            {trafficFailed.length > 0 && <p className="mt-2 text-sm text-amber-800">O tráfego de {labels(trafficFailed)} não pôde ser lido e não está nestes números.</p>}

            <div className="mt-6 grid gap-8 lg:grid-cols-[3fr_2fr]">
              <div className="min-w-0">
                <h2 className="text-base font-semibold text-[var(--fw-heading)]">Bloqueios por hora</h2>
                <p className="text-sm text-[var(--fw-text-muted)]">Todo o tráfego, inclusive a rede interna</p>
                <div className="mt-3 flex h-36 items-end gap-1 border-b border-[var(--fw-border-strong)]" role="img" aria-label={summary.peak ? `Bloqueios por hora, com pico às ${summary.peak.hourLabel}: ${fmt(summary.peak.blocked)}` : 'Sem bloqueios no período'}>
                  {summary.hourly.map((h) => (
                    <div key={h.hourLabel} title={`${h.hourLabel}: ${fmt(h.blocked)} bloqueios`} className={`min-w-0 flex-1 rounded-t-sm ${h.hourLabel === summary.peak?.hourLabel ? 'bg-amber-600' : 'bg-amber-600/45'}`} style={{ height: `${(h.blocked / maxHour) * 100}%` }} />
                  ))}
                </div>
                <div className="mt-1 flex justify-between text-xs tabular-nums text-[var(--fw-text-muted)]">
                  <span>{summary.hourly[0]?.hourLabel}</span>
                  <span>{summary.hourly[summary.hourly.length - 1]?.hourLabel}</span>
                </div>
              </div>
              <div className="min-w-0">
                <h2 className="text-base font-semibold text-[var(--fw-heading)]">Países mais bloqueados</h2>
                {summary.countries.length === 0 ? (
                  <p className="mt-3 text-sm text-[var(--fw-text-muted)]">{trafficPending.length > 0 ? 'Carregando…' : 'Sem bloqueios com país identificado.'}</p>
                ) : (
                  <ul className="mt-3 space-y-3 text-sm">
                    {summary.countries.map((c) => (
                      <li key={c.code}>
                        <div className="flex justify-between gap-3">
                          <span className="min-w-0 truncate text-[var(--fw-text-body)]">
                            <span className="mr-2">{flagEmoji(c.code)}</span>
                            {countryName(c.code)}
                          </span>
                          <span className="tabular-nums font-medium text-[var(--fw-heading)]">{fmt(c.blocked)}</span>
                        </div>
                        <div className="mt-1 h-1.5 rounded-full bg-[var(--fw-surface-alt)]">
                          <div className="h-full rounded-full bg-amber-600" style={{ width: `${(c.blocked / maxCountry) * 100}%` }} />
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </section>

          <section aria-label="O que pede ação">
            <h2 className="text-lg font-semibold text-[var(--fw-heading)]">O que pede ação</h2>
            {summary.actions.length === 0 ? (
              <p className="mt-2 flex items-center gap-2 text-sm text-emerald-800">
                <CheckCircle2 className="h-4 w-4" aria-hidden="true" /> Nada pendente no momento.
              </p>
            ) : (
              <ul className="mt-3 divide-y divide-[var(--fw-border)] rounded-xl border border-[var(--fw-border)] bg-white">
                {summary.actions.map((a) => (
                  <li key={a.key} className="grid gap-x-6 gap-y-2 p-4 md:grid-cols-[5rem_1fr_1fr_auto] md:items-start">
                    <span className={`w-fit rounded border px-2 py-0.5 text-xs font-semibold ${SEVERITY_CLASS[a.severity]}`}>{SEVERITY_LABEL[a.severity]}</span>
                    <div className="min-w-0">
                      <p className="font-semibold text-[var(--fw-heading)]">{a.title}</p>
                      <p className="text-sm text-[var(--fw-text-muted)]">
                        {a.vendors.map((v) => VENDOR_THEMES[v].label).join(', ')}. {a.why}
                      </p>
                    </div>
                    <p className="min-w-0 text-sm text-[var(--fw-text-body)]">{a.recommendation}</p>
                    {(a.section !== 'connect' || canConfigure) && (
                      <button type="button" onClick={() => onOpen(a.vendor, a.section)} className="inline-flex w-fit items-center gap-1 text-sm font-medium text-[var(--fw-accent)] hover:underline">
                        Detalhes <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
            {summary.totalActions > summary.actions.length && (
              <p className="mt-2 text-sm text-[var(--fw-text-muted)]">
                Mostrando os {summary.actions.length} mais importantes de {summary.totalActions}.
              </p>
            )}
          </section>
        </>
      )}
    </div>
  );
}
