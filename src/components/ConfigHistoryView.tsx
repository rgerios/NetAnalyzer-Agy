import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Camera, ChevronRight, Download, GitCompareArrows, Loader2, Search } from 'lucide-react';
import type { ConfigItemDiff, ConfigSectionDiff, ConfigSnapshotInfo, FirewallVendor } from '../types.ts';
import { vendorApiUrl } from '../utils/vendorApi.ts';

interface Props {
  vendor: FirewallVendor;
  readOnly: boolean;
}

const KIND = {
  added: { label: 'Criado', cls: 'text-emerald-800 bg-emerald-50 border-emerald-200' },
  removed: { label: 'Removido', cls: 'text-red-700 bg-red-50 border-red-200' },
  modified: { label: 'Alterado', cls: 'text-amber-800 bg-amber-50 border-amber-200' },
} as const;

const FIELD_LABELS: Record<string, string> = {
  name: 'Nome', enable: 'Habilitada', enabled: 'Habilitada', action: 'Ação', from: 'Zona de origem', to: 'Zona de destino',
  comment: 'Comentário', source: 'Origem', destination: 'Destino', service: 'Serviço', schedule: 'Horário', priority: 'Prioridade',
  users: 'Usuários', zone: 'Zona', translated_source: 'Origem traduzida', translated_destination: 'Destino traduzido',
  translated_service: 'Serviço traduzido', inbound: 'Interface de entrada', outbound: 'Interface de saída', host: 'Host', network: 'Rede',
  gateway: 'Gateway', address_object: 'Objetos de endereço', address_group: 'Grupos de endereço', service_object: 'Objetos de serviço', service_group: 'Grupos de serviço',
  status: 'Estado', comments: 'Comentário', srcintf: 'Interface de origem', dstintf: 'Interface de destino', srcaddr: 'Origem', dstaddr: 'Destino',
  groups: 'Grupos de usuários', nat: 'NAT', ippool: 'Usa IP Pool', poolname: 'IP Pool', logtraffic: 'Registro de log', 'utm-status': 'Perfis de segurança',
  extip: 'IP externo', extintf: 'Interface externa', mappedip: 'IP interno', extport: 'Porta externa', mappedport: 'Porta interna', portforward: 'Redireciona porta',
  startip: 'IP inicial', endip: 'IP final', member: 'Membros', subnet: 'Rede', dst: 'Destino', device: 'Interface', distance: 'Distância',
};

function fieldLabel(path: string): string {
  const [head, ...rest] = path.split('.');
  const label = FIELD_LABELS[head];
  if (!label) return path;
  return rest.length > 0 ? `${label} (${rest.join('.') === 'port' ? 'porta' : rest.join('.')})` : label;
}

const dayLabel = (day: string) => day.split('-').reverse().join('/');
const timeLabel = (iso: string) => new Date(iso).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
const snapLabel = (s: ConfigSnapshotInfo) => `${dayLabel(s.day)} às ${timeLabel(s.takenAt)}`;
const showValue = (v: string | null) => (v === null ? '—' : v === '' ? '(vazio)' : v === 'true' ? 'sim' : v === 'false' ? 'não' : v);

function changeCount(s: ConfigSnapshotInfo): number {
  return Object.values(s.changes?.sections ?? {}).reduce((n, c) => n + c.added + c.removed + c.modified + (c.reordered ? 1 : 0), 0);
}

function summaryText(s: ConfigSnapshotInfo): string {
  if (!s.changes) return 'Primeiro registro';
  const n = changeCount(s);
  return n === 0 ? 'Sem alteração' : `${n.toLocaleString('pt-BR')} ${n === 1 ? 'mudança' : 'mudanças'}`;
}

function ItemRow({ item }: { item: ConfigItemDiff }) {
  const [open, setOpen] = useState(false);
  const kind = KIND[item.kind];
  return (
    <li className="border-t border-[var(--fw-border)]">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="w-full flex items-center gap-2.5 px-4 py-2.5 text-left text-sm hover:bg-[var(--fw-surface-alt)]"
      >
        <ChevronRight className={`w-4 h-4 shrink-0 text-[var(--fw-text-subtle)] transition-transform ${open ? 'rotate-90' : ''}`} aria-hidden="true" />
        <span className={`shrink-0 px-2 py-0.5 text-xs font-medium border rounded ${kind.cls}`}>{kind.label}</span>
        <span className="min-w-0 break-words text-[var(--fw-heading)]">{item.name}</span>
        {item.opened && (
          <span className="ml-auto shrink-0 inline-flex items-center gap-1 text-xs font-medium text-red-700">
            <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" /> Libera qualquer tráfego
          </span>
        )}
      </button>
      {open && (
        <div className="px-4 pb-3 overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left text-[var(--fw-text-muted)]">
                <th className="py-1.5 pr-3 font-medium w-1/4">Campo</th>
                {item.kind !== 'added' && <th className="py-1.5 pr-3 font-medium">Antes</th>}
                {item.kind !== 'removed' && <th className="py-1.5 font-medium">Depois</th>}
              </tr>
            </thead>
            <tbody>
              {item.fields.map((f) => (
                <tr key={f.path} className="border-t border-[var(--fw-border)] align-top">
                  <td className="py-1.5 pr-3 text-[var(--fw-text-body)] break-words">{fieldLabel(f.path)}</td>
                  {item.kind !== 'added' && <td className="py-1.5 pr-3 font-mono break-all text-red-700">{showValue(f.before)}</td>}
                  {item.kind !== 'removed' && <td className="py-1.5 font-mono break-all text-emerald-800">{showValue(f.after)}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </li>
  );
}

/** Snapshots diários da configuração do firewall: lista por dia, comparação e download. */
export function ConfigHistoryView({ vendor, readOnly }: Props) {
  const [snapshots, setSnapshots] = useState<ConfigSnapshotInfo[] | null>(null);
  const [fromId, setFromId] = useState<number | null>(null);
  const [toId, setToId] = useState<number | null>(null);
  const [diff, setDiff] = useState<ConfigSectionDiff[] | null>(null);
  const [query, setQuery] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const select = useCallback((list: ConfigSnapshotInfo[], id: number) => {
    const at = list.findIndex((s) => s.id === id);
    setToId(id);
    setFromId(list[at + 1]?.id ?? null);
  }, []);

  const load = useCallback(async () => {
    try {
      const res = await fetch(vendorApiUrl(vendor, '/config-history'));
      const data = (await res.json().catch(() => ({}))) as { snapshots?: ConfigSnapshotInfo[]; error?: string };
      if (!res.ok || !data.snapshots) throw new Error(data.error || 'O histórico de configuração precisa do banco PostgreSQL.');
      setSnapshots(data.snapshots);
      if (data.snapshots.length > 0) select(data.snapshots, data.snapshots[0].id);
    } catch (err) {
      setSnapshots([]);
      setError(err instanceof Error ? err.message : 'Não foi possível carregar o histórico.');
    }
  }, [vendor, select]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    setDiff(null);
    if (fromId === null || toId === null) return undefined;
    const controller = new AbortController();
    void (async () => {
      try {
        const res = await fetch(vendorApiUrl(vendor, `/config-history/diff?from=${fromId}&to=${toId}`), { signal: controller.signal });
        const data = (await res.json()) as { sections?: ConfigSectionDiff[]; error?: string };
        if (!res.ok || !data.sections) throw new Error(data.error || 'Não foi possível comparar.');
        setDiff(data.sections);
        setError(null);
      } catch (err) {
        if (!controller.signal.aborted) setError(err instanceof Error ? err.message : 'Não foi possível comparar.');
      }
    })();
    return () => controller.abort();
  }, [vendor, fromId, toId]);

  const saveNow = async () => {
    setSaving(true);
    setError(null);
    try {
      const res = await fetch(vendorApiUrl(vendor, '/config-history'), { method: 'POST' });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) throw new Error(data.error || 'Não foi possível gravar a configuração.');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Não foi possível gravar a configuração.');
    } finally {
      setSaving(false);
    }
  };

  const current = snapshots?.find((s) => s.id === toId) ?? null;
  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (diff ?? [])
      .filter((s) => s.items.length > 0 || s.reordered)
      .map((s) => ({
        ...s,
        items: q
          ? s.items.filter((i) => `${i.name} ${i.fields.map((f) => `${f.before ?? ''} ${f.after ?? ''}`).join(' ')}`.toLowerCase().includes(q))
          : s.items,
      }))
      .filter((s) => !q || s.items.length > 0);
  }, [diff, query]);
  const notCompared = (diff ?? []).filter((s) => s.notCompared);

  if (snapshots === null) {
    return (
      <p className="flex items-center gap-2 text-sm text-[var(--fw-text-muted)]">
        <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" /> Carregando histórico…
      </p>
    );
  }

  const selectCls = 'px-2.5 py-1.5 text-sm bg-white text-[var(--fw-heading)] border border-[var(--fw-border-strong)] rounded-md';

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-[var(--fw-heading)]">Histórico de configuração</h2>
          <p className="text-sm text-[var(--fw-text-muted)] mt-0.5">
            Uma cópia por dia, guardada por 90 dias, e uma por mês até completar um ano. Senhas e chaves não são gravadas.
          </p>
        </div>
        {!readOnly && (
          <button
            type="button"
            onClick={() => void saveNow()}
            disabled={saving}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-sm font-medium text-white bg-[var(--fw-accent)] rounded-md hover:bg-[var(--fw-accent-hover)] disabled:opacity-60"
          >
            {saving ? <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" /> : <Camera className="w-4 h-4" aria-hidden="true" />}
            {saving ? 'Lendo o firewall…' : 'Salvar agora'}
          </button>
        )}
      </div>

      {error && (
        <p role="alert" className="px-4 py-3 text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg">
          {error}
        </p>
      )}

      {snapshots.length === 0 ? (
        <div className="bg-white border border-[var(--fw-border)] rounded-lg p-8 text-sm text-[var(--fw-text-body)]">
          Nenhuma cópia gravada ainda. A primeira é feita sozinha após a próxima sincronização com o firewall
          {readOnly ? '.' : ', ou use “Salvar agora”.'}
        </div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-[260px_minmax(0,1fr)] items-start">
          <ul className="bg-white border border-[var(--fw-border)] rounded-lg overflow-y-auto max-h-64 lg:max-h-[70vh]" aria-label="Cópias gravadas">
            {snapshots.map((s) => {
              const active = s.id === toId;
              return (
                <li key={s.id} className="border-b last:border-b-0 border-[var(--fw-border)]">
                  <button
                    type="button"
                    onClick={() => select(snapshots, s.id)}
                    aria-current={active}
                    className={`w-full px-4 py-2.5 text-left border-l-2 ${active ? 'border-l-[var(--fw-accent)] bg-[var(--fw-surface-alt)]' : 'border-l-transparent hover:bg-[var(--fw-surface-alt)]'}`}
                  >
                    <span className="flex items-baseline justify-between gap-2">
                      <span className="text-sm font-medium text-[var(--fw-heading)] tabular-nums">{dayLabel(s.day)}</span>
                      <span className="text-xs text-[var(--fw-text-muted)] tabular-nums">{timeLabel(s.takenAt)}</span>
                    </span>
                    <span className={`block text-xs mt-0.5 ${changeCount(s) > 0 ? 'text-amber-800 font-medium' : 'text-[var(--fw-text-muted)]'}`}>
                      {summaryText(s)}
                      {s.trigger === 'manual' ? ' · manual' : ''}
                    </span>
                    {(s.changes?.opened.length ?? 0) > 0 && (
                      <span className="block text-xs mt-0.5 font-medium text-red-700">
                        {s.changes?.opened.length} regra(s) abertas para Any
                      </span>
                    )}
                  </button>
                </li>
              );
            })}
          </ul>

          <div className="space-y-4 min-w-0">
            {current && (
              <div className="bg-white border border-[var(--fw-border)] rounded-lg p-4 space-y-3">
                <div className="flex flex-wrap items-center gap-2 text-sm text-[var(--fw-text-body)]">
                  <GitCompareArrows className="w-4 h-4 text-[var(--fw-accent)]" aria-hidden="true" />
                  <label htmlFor="cfg-from">Comparar</label>
                  <select id="cfg-from" value={fromId ?? ''} onChange={(e) => setFromId(e.target.value ? Number(e.target.value) : null)} className={selectCls}>
                    <option value="">escolha uma cópia</option>
                    {snapshots.filter((s) => s.takenAt < current.takenAt).map((s) => (
                      <option key={s.id} value={s.id}>{snapLabel(s)}</option>
                    ))}
                  </select>
                  <span>com <strong className="text-[var(--fw-heading)]">{snapLabel(current)}</strong></span>
                  {!readOnly && (
                    <a
                      href={vendorApiUrl(vendor, `/config-history/${current.id}/download`)}
                      className="ml-auto inline-flex items-center gap-1.5 px-3 py-1.5 text-sm font-medium text-[var(--fw-text-body)] border border-[var(--fw-border-strong)] rounded-md hover:bg-[var(--fw-surface-alt)]"
                    >
                      <Download className="w-4 h-4" aria-hidden="true" /> Baixar esta cópia
                    </a>
                  )}
                </div>
                <dl className="flex flex-wrap gap-x-5 gap-y-1.5 text-xs">
                  {current.sections.map((s) => (
                    <div key={s.key} className="flex gap-1.5">
                      <dt className="text-[var(--fw-text-muted)]">{s.label}</dt>
                      <dd className={`font-medium tabular-nums ${s.status === 'ok' ? 'text-[var(--fw-heading)]' : 'text-amber-800'}`}>
                        {s.status === 'ok' ? s.count.toLocaleString('pt-BR') : s.status === 'error' ? 'falha na leitura' : 'não disponível'}
                      </dd>
                    </div>
                  ))}
                </dl>
              </div>
            )}

            {fromId === null ? (
              <p className="px-1 text-sm text-[var(--fw-text-muted)]">
                {snapshots.length === 1 ? 'A comparação aparece a partir da segunda cópia.' : 'Escolha uma cópia anterior para comparar.'}
              </p>
            ) : diff === null ? (
              !error && (
                <p className="flex items-center gap-2 px-1 text-sm text-[var(--fw-text-muted)]">
                  <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" /> Comparando…
                </p>
              )
            ) : (
              <>
                {(shown.length > 0 || query) && (
                  <div className="relative max-w-sm">
                    <Search className="w-4 h-4 text-[var(--fw-text-subtle)] absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
                    <input
                      type="search"
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      aria-label="Filtrar mudanças"
                      placeholder="Filtrar por nome, IP ou valor"
                      className="w-full pl-9 pr-3 py-2 text-sm bg-white border border-[var(--fw-border-strong)] rounded-md"
                    />
                  </div>
                )}
                {shown.length === 0 && (
                  <p className="bg-white border border-[var(--fw-border)] rounded-lg p-6 text-sm text-[var(--fw-text-body)]">
                    {query
                      ? 'Nenhuma mudança com esse texto.'
                      : notCompared.length > 0
                        ? 'Nenhuma alteração nas categorias comparadas.'
                        : 'Nenhuma alteração entre as duas cópias.'}
                  </p>
                )}
                {shown.map((s) => {
                  const total = s.totals.added + s.totals.removed + s.totals.modified;
                  return (
                    <section key={s.key} className="bg-white border border-[var(--fw-border)] rounded-lg overflow-hidden">
                      <h3 className="px-4 py-3 flex flex-wrap items-baseline gap-x-3 text-sm font-semibold text-[var(--fw-heading)]">
                        {s.label}
                        <span className="text-xs font-normal text-[var(--fw-text-muted)]">
                          {[
                            s.totals.added && `${s.totals.added} criado(s)`,
                            s.totals.removed && `${s.totals.removed} removido(s)`,
                            s.totals.modified && `${s.totals.modified} alterado(s)`,
                            s.reordered && 'a ordem mudou',
                          ].filter(Boolean).join(' · ')}
                        </span>
                      </h3>
                      <ul>
                        {s.items.map((i, n) => <ItemRow key={`${s.key}-${i.kind}-${i.name}-${n}`} item={i} />)}
                      </ul>
                      {!query && total > s.items.length && (
                        <p className="px-4 py-2.5 border-t border-[var(--fw-border)] text-xs text-[var(--fw-text-muted)]">
                          Mostrando {s.items.length} de {total.toLocaleString('pt-BR')} mudanças.
                        </p>
                      )}
                    </section>
                  );
                })}
                {notCompared.length > 0 && (
                  <p className="px-1 text-xs text-[var(--fw-text-muted)]">
                    Não comparadas, porque o firewall não entregou os dados nos dois dias: {notCompared.map((s) => s.label).join(', ')}.
                  </p>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
