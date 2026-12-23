import { Search, X } from 'lucide-react';
import type { BehaviorReport } from '../../shared/behavior.ts';
import { countryName, flagEmoji } from '../utils/countryNames.ts';
import { trafficExposure } from '../utils/behaviorSignals.ts';
import type { PostureResult } from '../utils/posture.ts';

export type BehaviorKpi = 'risk' | 'connections' | 'countries' | 'blocked' | 'threat';

const fmt = (n: number) => n.toLocaleString('pt-BR');
const pct = (a: number, b: number) => (b > 0 ? Math.round((a / b) * 100) : 0);

function Bar({ value, max, color }: { value: number; max: number; color: string }) {
  return (
    <div className="h-1.5 w-full rounded-full bg-[var(--fw-border)] overflow-hidden" aria-hidden="true">
      <div className="h-full rounded-full" style={{ width: `${Math.max(2, (value / Math.max(1, max)) * 100)}%`, background: color }} />
    </div>
  );
}

function IpButton({ ip, onInvestigate }: { ip: string; onInvestigate: (q: string) => void }) {
  return (
    <button
      type="button"
      onClick={() => onInvestigate(ip)}
      title={`Abrir os syslogs de ${ip}`}
      className="inline-flex items-center gap-1 font-mono text-[var(--fw-heading)] hover:text-[var(--fw-accent-mid)] hover:underline"
    >
      {ip}
      <Search size={11} aria-hidden="true" />
    </button>
  );
}

/**
 * Detalhe de um cartão do Behavior (risco, conexões, países, bloqueadas, ameaças): o cartão vira
 * porta de entrada. IPs abrem os syslogs; países abrem o painel do país no mapa.
 */
export function BehaviorKpiPanel({
  kpi,
  report,
  posture,
  isAws,
  onClose,
  onInvestigate,
  onSelectCountry,
}: {
  kpi: BehaviorKpi;
  report: BehaviorReport;
  posture: PostureResult;
  isAws: boolean;
  onClose: () => void;
  onInvestigate: (query: string) => void;
  onSelectCountry: (code: string) => void;
}) {
  const t = report.totals;
  const unit = isAws ? 'requisições' : 'conexões';
  const title: Record<BehaviorKpi, string> = {
    risk: 'Como a nota de segurança foi calculada',
    connections: isAws ? 'Quem mais acessa (IPs públicos)' : 'IPs públicos mais contatados',
    countries: 'Países',
    blocked: 'O que foi bloqueado',
    threat: 'Contato com IPs em listas de ameaça',
  };

  const ipRow = (ip: BehaviorReport['ips'][number], value: number, max: number, color: string, extra?: string) => (
    <li key={ip.ip} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1 py-1.5">
      <div className="min-w-0 truncate text-xs">
        <IpButton ip={ip.ip} onInvestigate={onInvestigate} />
        <span className="ml-2 text-[var(--fw-text-subtle)]">
          {ip.country ? `${flagEmoji(ip.country)} ${countryName(ip.country)}` : 'sem país'}
          {ip.asnOrg ? ` · ${ip.asnOrg}` : ''}
          {extra ? ` · ${extra}` : ''}
        </span>
      </div>
      <span className="text-xs tabular-nums text-[var(--fw-text-body)]">{fmt(value)}</span>
      <div className="col-span-2">
        <Bar value={value} max={max} color={color} />
      </div>
    </li>
  );

  const countryRow = (c: BehaviorReport['countries'][number], value: number, max: number, color: string, extra: string) => (
    <li key={c.code} className="py-1.5">
      <button type="button" onClick={() => onSelectCountry(c.code)} className="w-full text-left group" title={`Abrir ${countryName(c.code)} no mapa`}>
        <div className="flex items-center justify-between gap-3 text-xs">
          <span className="truncate font-semibold text-[var(--fw-heading)] group-hover:text-[var(--fw-accent-mid)] group-hover:underline">
            {flagEmoji(c.code)} {countryName(c.code)}
          </span>
          <span className="tabular-nums text-[var(--fw-text-body)] whitespace-nowrap">
            {fmt(value)} <span className="text-[var(--fw-text-subtle)]">{extra}</span>
          </span>
        </div>
        <div className="mt-1">
          <Bar value={value} max={max} color={color} />
        </div>
      </button>
    </li>
  );

  let body: React.ReactNode;
  if (kpi === 'risk') {
    const r = trafficExposure(report);
    body = (
      <div className="grid gap-4 md:grid-cols-2">
        <div>
          <p className="mb-2 text-xs font-semibold text-[var(--fw-heading)]">O que tira pontos da nota (começa em 100)</p>
          {posture.grade === 'unknown' ? (
            <p className="text-xs text-[var(--fw-text-muted)]">Ainda não há dados para calcular a nota.</p>
          ) : posture.findings.length === 0 ? (
            <p className="text-xs text-[var(--fw-text-muted)]">Nada a descontar no momento.</p>
          ) : (
            <ul className="space-y-1.5 text-xs">
              {posture.findings.map((f) => (
                <li key={f.id} className="flex justify-between gap-3">
                  <span className="text-[var(--fw-text-body)]">{f.title}</span>
                  <span className="tabular-nums font-semibold text-red-500">-{f.penalty}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <p className="mb-2 text-xs font-semibold text-[var(--fw-heading)]">Exposição do tráfego no período: {r.level}</p>
          {r.factors.length ? (
      <ul className="space-y-2">
        {r.factors.map((f) => (
          <li key={f.label} className="text-xs">
            <div className="flex justify-between gap-3">
              <span className="text-[var(--fw-text-body)]">{f.label}</span>
              <span className="tabular-nums text-[var(--fw-text-subtle)]">
                {Math.round(f.points)} / {f.max}
              </span>
            </div>
            <div className="mt-1">
              <Bar value={f.points} max={f.max} color={r.color} />
            </div>
          </li>
        ))}
        <li className="pt-1 text-[11px] text-[var(--fw-text-subtle)]">
          Mede só o tráfego externo do período escolhido e não entra na nota.
        </li>
      </ul>
          ) : (
            <p className="text-xs text-[var(--fw-text-muted)]">Sem dados no período.</p>
          )}
        </div>
      </div>
    );
  } else if (kpi === 'connections') {
    const list = report.ips.slice(0, 15);
    const max = Math.max(1, ...list.map((i) => i.connections));
    body = (
      <ul className="divide-y divide-[var(--fw-border)]">
        {list.map((ip) => ipRow(ip, ip.connections, max, '#38bdf8', ip.blocked ? `${fmt(ip.blocked)} bloq.` : undefined))}
      </ul>
    );
  } else if (kpi === 'countries') {
    const list = report.countries.slice(0, 20);
    const max = Math.max(1, ...list.map((c) => c.connections));
    body = (
      <ul>
        {list.map((c) => countryRow(c, c.connections, max, '#2dd4bf', `${unit} · ${fmt(c.ips)} IPs${c.blocked ? ` · ${pct(c.blocked, c.connections)}% bloq.` : ''}`))}
      </ul>
    );
  } else if (kpi === 'blocked') {
    const countries = report.countries.filter((c) => c.blocked > 0).sort((a, b) => b.blocked - a.blocked).slice(0, 10);
    const ips = report.ips.filter((i) => i.blocked > 0).sort((a, b) => b.blocked - a.blocked).slice(0, 10);
    const ports = (report.ports ?? []).filter((p) => p.blocked > 0).sort((a, b) => b.blocked - a.blocked).slice(0, 8);
    const maxC = Math.max(1, ...countries.map((c) => c.blocked));
    const maxI = Math.max(1, ...ips.map((i) => i.blocked));
    const maxP = Math.max(1, ...ports.map((p) => p.blocked));
    body =
      t.blocked === 0 ? (
        <p className="text-xs text-[var(--fw-text-muted)]">Nenhum bloqueio no período.</p>
      ) : (
        <div className="grid gap-4 md:grid-cols-3">
          <div>
            <p className="eyebrow mb-1">Por país</p>
            <ul>
              {countries.map((c) =>
                countryRow(c, c.blocked, maxC, '#fbbf24', `de ${fmt(c.connections)} (${pct(c.blocked, c.connections)}%)`)
              )}
            </ul>
            {isAws && (
              <p className="mt-1 text-[11px] text-[var(--fw-text-subtle)]">Inclui os bloqueios do WAF (GeoIP, regras gerenciadas e limite de taxa).</p>
            )}
          </div>
          <div>
            <p className="eyebrow mb-1">Por IP</p>
            <ul className="divide-y divide-[var(--fw-border)]">{ips.map((ip) => ipRow(ip, ip.blocked, maxI, '#fbbf24'))}</ul>
            {ips.length === 0 && <p className="text-xs text-[var(--fw-text-muted)]">Os bloqueios estão fora dos 150 IPs mais ativos.</p>}
          </div>
          <div>
            <p className="eyebrow mb-1">Por porta</p>
            <ul>
              {ports.map((p) => (
                <li key={`${p.port}/${p.proto}`} className="py-1.5 text-xs">
                  <div className="flex justify-between gap-3">
                    <span className="font-mono text-[var(--fw-heading)]">
                      {p.port}/{p.proto} <span className="font-sans text-[var(--fw-text-subtle)]">{p.service}</span>
                    </span>
                    <span className="tabular-nums">{fmt(p.blocked)}</span>
                  </div>
                  <div className="mt-1">
                    <Bar value={p.blocked} max={maxP} color="#fbbf24" />
                  </div>
                </li>
              ))}
            </ul>
            {ports.length === 0 && <p className="text-xs text-[var(--fw-text-muted)]">Sem porta de destino nos bloqueios{isAws ? ' (o WAF não registra porta)' : ''}.</p>}
          </div>
        </div>
      );
  } else {
    const list = report.threats.slice(0, 20);
    const max = Math.max(1, ...list.map((i) => i.connections));
    const basesOk = report.intel.sources.some((s) => s.kind === 'list' && s.entries > 0);
    body = list.length ? (
      <ul className="divide-y divide-[var(--fw-border)]">
        {list.map((ip) => ipRow(ip, ip.connections, max, '#f87171', ip.threats.join(', ')))}
      </ul>
    ) : (
      <p className="text-xs text-[var(--fw-text-muted)]">
        {basesOk
          ? 'Nenhum IP do período está em blacklist, botnet ou Tor.'
          : 'As bases de reputação (blacklist, botnet e Tor) ainda não foram baixadas: sem elas este número fica em 0. Use "Atualizar bases agora" no topo da tela.'}
      </p>
    );
  }

  return (
    <section className="glass-card p-4 animate-[brain-pop_200ms_ease-out]" aria-label={title[kpi]}>
      <div className="mb-3 flex items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-[var(--fw-heading)]">{title[kpi]}</h3>
        <button type="button" onClick={onClose} aria-label="Fechar detalhe" className="rounded p-1 text-[var(--fw-text-subtle)] hover:text-[var(--fw-heading)]">
          <X size={14} />
        </button>
      </div>
      {body}
    </section>
  );
}
