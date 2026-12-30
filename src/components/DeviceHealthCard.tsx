import type { DeviceHealth, VpnTunnelStatus } from '../types.ts';
import { fmtBytes, formatDateTime } from '../utils/resourceFormat.ts';

const num = (v: number | null, unit: string, digits = 0) =>
  v === null ? '—' : `${v.toLocaleString('pt-BR', { maximumFractionDigits: digits })}${unit}`;
const HA_MODES: Record<string, string> = { 'a-p': 'Ativo-passivo', 'a-a': 'Ativo-ativo' };

function State({ ok, yes, no }: { ok: boolean; yes: string; no: string }) {
  return <span className={`font-medium ${ok ? 'text-emerald-800' : 'text-red-700'}`}>{ok ? yes : no}</span>;
}

const TH = 'py-1.5 pr-3 font-medium';
const TD = 'py-1.5 pr-3';

/** SD-WAN, VPNs, cluster, disco e sensores: o que o firewall informa além de CPU, memória e banda. */
export function DeviceHealthCard({ health, vpns }: { health: DeviceHealth; vpns: VpnTunnelStatus[] }) {
  const facts = [
    { label: 'Sessões novas', value: num(health.sessionRate, '/s') },
    { label: 'Uso do disco', value: num(health.diskPercent, '%') },
    { label: 'Alta disponibilidade', value: health.ha ? (HA_MODES[health.ha.mode] ?? health.ha.mode) : 'Sem cluster' },
  ];
  const sensors = [...health.sensors].sort((a, b) => Number(b.alarm) - Number(a.alarm));
  return (
    <section className="bg-white border border-[var(--fw-border)] rounded-lg p-4 space-y-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold text-[var(--fw-heading)]">Saúde do equipamento</h3>
        <span className="text-xs text-[var(--fw-text-muted)]">Leitura de {formatDateTime(health.at)}</span>
      </div>

      <dl className="flex flex-wrap gap-x-8 gap-y-2">
        {facts.map((f) => (
          <div key={f.label}>
            <dt className="text-xs text-[var(--fw-text-muted)]">{f.label}</dt>
            <dd className="text-sm font-semibold tabular-nums text-[var(--fw-heading)]">{f.value}</dd>
          </div>
        ))}
      </dl>

      {(health.ha?.members.length ?? 0) > 0 && (
        <ul className="text-xs space-y-1" aria-label="Equipamentos do cluster">
          {health.ha?.members.map((m) => (
            <li key={m.name} className="flex gap-2">
              <span className="text-[var(--fw-heading)]">{m.name}</span>
              {m.inSync === null ? <span className="text-[var(--fw-text-muted)]">sincronia não informada</span> : <State ok={m.inSync} yes="em sincronia" no="fora de sincronia" />}
            </li>
          ))}
        </ul>
      )}

      <div className="grid gap-6 xl:grid-cols-2">
        {health.sdwan.length > 0 && (
          <div className="overflow-x-auto">
            <h4 className="text-xs font-semibold text-[var(--fw-heading)] mb-1">Links SD-WAN</h4>
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-[var(--fw-text-muted)]">
                  <th className={TH}>Interface</th>
                  <th className={TH}>Teste</th>
                  <th className={TH}>Estado</th>
                  <th className={`${TH} text-right`}>Latência</th>
                  <th className={`${TH} text-right`}>Jitter</th>
                  <th className={`${TH} text-right`}>Perda</th>
                </tr>
              </thead>
              <tbody>
                {health.sdwan.map((l) => (
                  <tr key={`${l.check}|${l.iface}`} className="border-t border-[var(--fw-border)]">
                    <td className={`${TD} font-medium text-[var(--fw-heading)]`}>{l.iface}</td>
                    <td className={TD}>{l.check}</td>
                    <td className={TD}><State ok={l.alive} yes="No ar" no="Sem resposta" /></td>
                    <td className={`${TD} text-right tabular-nums`}>{num(l.latencyMs, ' ms', 1)}</td>
                    <td className={`${TD} text-right tabular-nums`}>{num(l.jitterMs, ' ms', 1)}</td>
                    <td className={`${TD} text-right tabular-nums`}>{num(l.lossPercent, '%', 1)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {vpns.length > 0 && (
          <div className="overflow-auto max-h-72">
            <h4 className="text-xs font-semibold text-[var(--fw-heading)] mb-1">VPNs</h4>
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-[var(--fw-text-muted)]">
                  <th className={TH}>Túnel</th>
                  <th className={TH}>Estado</th>
                  <th className={`${TH} text-right`}>Entrada</th>
                  <th className={`${TH} text-right`}>Saída</th>
                </tr>
              </thead>
              <tbody>
                {vpns.map((v, i) => (
                  <tr key={`${v.name}|${i}`} className="border-t border-[var(--fw-border)]">
                    <td className={TD}>
                      <span className="font-medium text-[var(--fw-heading)]">{v.name}</span>
                      <span className="block text-[var(--fw-text-muted)]">{v.type === 'sslvpn' ? `${v.activeUsers ?? 0} usuário(s)` : v.peer}</span>
                    </td>
                    <td className={TD}><State ok={v.status === 'up'} yes="No ar" no="Fora do ar" /></td>
                    <td className={`${TD} text-right tabular-nums`}>{v.type === 'sslvpn' ? '—' : fmtBytes(v.rxBytes)}</td>
                    <td className={`${TD} text-right tabular-nums`}>{v.type === 'sslvpn' ? '—' : fmtBytes(v.txBytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {sensors.length > 0 && (
        <details>
          <summary className="text-xs font-semibold text-[var(--fw-heading)] cursor-pointer">
            Sensores ({sensors.length}){sensors.some((s) => s.alarm) && <span className="text-red-700"> · {sensors.filter((s) => s.alarm).length} em alarme</span>}
          </summary>
          <dl className="mt-2 grid gap-x-6 gap-y-1 sm:grid-cols-2 xl:grid-cols-3 text-xs">
            {sensors.map((s, i) => (
              <div key={`${s.name}|${i}`} className="flex justify-between gap-3">
                <dt className="text-[var(--fw-text-muted)]">{s.name}</dt>
                <dd className={`tabular-nums ${s.alarm ? 'font-semibold text-red-700' : 'text-[var(--fw-heading)]'}`}>{s.value}</dd>
              </div>
            ))}
          </dl>
        </details>
      )}
    </section>
  );
}
