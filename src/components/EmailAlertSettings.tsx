import { useState } from 'react';
import { Send } from 'lucide-react';
import type { EmailPublicConfig, EmailSecurity, EmailTopic, FirewallVendor, NotificationPublicConfig } from '../types.ts';
import { EMAIL_TOPICS } from '../types.ts';
import { vendorApiUrl } from '../utils/vendorApi.ts';

const TOPIC_LABEL: Record<EmailTopic, string> = {
  link: 'Links de internet e SD-WAN',
  vpn: 'Túneis VPN',
  collector: 'Firewall sem acesso ou sem logs',
  port: 'Portas internas',
  resource: 'CPU, memória, banda, sensores e cluster',
  license: 'Licenças',
  config: 'Mudanças de configuração',
  security: 'Segurança e tráfego fora do comum',
};
const DEFAULT_PORT: Record<EmailSecurity, number> = { starttls: 587, ssl: 465, none: 25 };
const inputClass =
  'w-full px-3 py-1.5 border border-[var(--fw-border-strong)] rounded text-[var(--fw-heading)] bg-[var(--fw-bg-input)]';
const checkClass = 'rounded border-[var(--fw-border-strong)] accent-[var(--fw-accent)]';
const labelClass = 'font-medium text-[var(--fw-text-body)]';

const draftOf = (c: EmailPublicConfig) => ({
  host: c.host,
  port: String(c.port),
  security: c.security,
  username: c.username,
  from: c.from,
  to: c.to.join(', '),
  ignoreTlsErrors: c.ignoreTlsErrors,
  topics: c.topics,
  delayMinutes: c.delayMinutes,
});

interface Props {
  vendor: FirewallVendor;
  config: EmailPublicConfig;
  onSaved: (config: NotificationPublicConfig) => void;
}

export function EmailAlertSettings({ vendor, config, onSaved }: Props) {
  const [draft, setDraft] = useState(() => draftOf(config));
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null);
  const set = (patch: Partial<typeof draft>) => setDraft((d) => ({ ...d, ...patch }));

  const post = async (path: string, body: unknown, okText: (data: { rejected?: string[] }) => string) => {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await fetch(vendorApiUrl(vendor, path), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      setFeedback(res.ok ? { ok: true, text: okText(data) } : { ok: false, text: data.error || 'Não foi possível concluir.' });
      return res.ok ? data : null;
    } catch {
      setFeedback({ ok: false, text: 'Sem conexão com o servidor. Tente de novo.' });
      return null;
    } finally {
      setBusy(false);
    }
  };

  const save = async (enabled: boolean) => {
    const data = (await post('/notifications/email', { ...draft, enabled, password }, () => (enabled ? 'E-mail salvo e ligado.' : 'E-mail salvo. O envio está desligado.'))) as NotificationPublicConfig | null;
    if (!data) return;
    setPassword('');
    setDraft(draftOf(data.email));
    onSaved(data);
  };

  const dirty = password !== '' || JSON.stringify(draft) !== JSON.stringify(draftOf(config));
  const { status } = config;

  return (
    <div className="pt-3 border-t border-[var(--fw-border-soft)] space-y-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--fw-text-subtle)]">5. Alertas por e-mail (todos os firewalls)</p>
        <span role="status" className={`font-medium ${feedback?.ok ? 'text-emerald-800' : 'text-red-700'}`}>{feedback?.text}</span>
      </div>

      <label className="inline-flex items-center gap-2 font-medium text-[var(--fw-heading)] cursor-pointer">
        <input type="checkbox" checked={config.enabled} disabled={busy} onChange={(e) => void save(e.target.checked)} className={checkClass} />
        Enviar alertas por e-mail
      </label>

      <fieldset className="space-y-1.5">
        <legend className={labelClass}>O que enviar</legend>
        <div className="grid gap-x-5 gap-y-1.5 sm:grid-cols-2 xl:grid-cols-4 pt-1.5">
          {EMAIL_TOPICS.map((t) => (
            <label key={t} className="inline-flex items-center gap-2 text-[var(--fw-text-body)] cursor-pointer">
              <input
                type="checkbox"
                checked={draft.topics.includes(t)}
                onChange={(e) => set({ topics: EMAIL_TOPICS.filter((x) => (x === t ? e.target.checked : draft.topics.includes(x))) })}
                className={checkClass}
              />
              {TOPIC_LABEL[t]}
            </label>
          ))}
        </div>
      </fieldset>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <label className="block space-y-1.5">
          <span className={labelClass}>Servidor SMTP</span>
          <input type="text" value={draft.host} onChange={(e) => set({ host: e.target.value })} placeholder="smtp.empresa.com.br" className={inputClass} />
        </label>
        <label className="block space-y-1.5">
          <span className={labelClass}>Segurança</span>
          <select
            value={draft.security}
            onChange={(e) => {
              const security = e.target.value as EmailSecurity;
              set({ security, port: String(DEFAULT_PORT[security]) });
            }}
            className={inputClass}
          >
            <option value="starttls">STARTTLS (587)</option>
            <option value="ssl">SSL/TLS (465)</option>
            <option value="none">Sem criptografia (só sem senha)</option>
          </select>
        </label>
        <label className="block space-y-1.5">
          <span className={labelClass}>Porta</span>
          <input type="number" min={1} max={65535} value={draft.port} onChange={(e) => set({ port: e.target.value })} className={inputClass} />
        </label>
        <label className="block space-y-1.5">
          <span className={labelClass}>Confirmar antes de avisar</span>
          <select value={draft.delayMinutes} onChange={(e) => set({ delayMinutes: Number(e.target.value) })} className={inputClass}>
            {[...new Set([0, 1, 2, 3, 5, 10, 15, 30, draft.delayMinutes])].sort((a, b) => a - b).map((m) => (
              <option key={m} value={m}>{m === 0 ? 'Avisar na hora' : `Esperar ${m} min`}</option>
            ))}
          </select>
        </label>
        <label className="block space-y-1.5">
          <span className={labelClass}>Usuário (vazio se não exigir)</span>
          <input type="text" autoComplete="off" value={draft.username} onChange={(e) => set({ username: e.target.value })} className={inputClass} />
        </label>
        <label className="block space-y-1.5">
          <span className={labelClass}>
            Senha {config.hasPassword && <span className="text-emerald-800">· salva</span>}
          </span>
          <input
            type="password"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder={config.hasPassword ? 'Informe para substituir' : ''}
            className={inputClass}
          />
        </label>
        <label className="block space-y-1.5">
          <span className={labelClass}>Remetente</span>
          <input type="text" value={draft.from} onChange={(e) => set({ from: e.target.value })} placeholder="alertas@empresa.com.br" className={inputClass} />
        </label>
        <label className="block space-y-1.5">
          <span className={labelClass}>Destinatários (separe por vírgula)</span>
          <input type="text" value={draft.to} onChange={(e) => set({ to: e.target.value })} placeholder="ti@empresa.com.br, noc@empresa.com.br" className={inputClass} />
        </label>
      </div>

      <label className="inline-flex items-center gap-2 text-[var(--fw-text-body)] cursor-pointer">
        <input type="checkbox" checked={draft.ignoreTlsErrors} onChange={(e) => set({ ignoreTlsErrors: e.target.checked })} className={checkClass} />
        Aceitar certificado autoassinado (só para servidor da própria rede)
      </label>

      <p className="text-[var(--fw-text-muted)]">
        Links, VPNs, portas, recursos e acesso ao firewall geram um e-mail na queda e outro na volta, com a duração. Ao ligar, o que já está em alerta também é enviado.
        Sem conexão com o servidor de e-mail, os avisos ficam na fila e são reenviados por até 48 horas.
      </p>

      {(status.queued > 0 || status.lastError || status.lastSentAt) && (
        <p className="text-[var(--fw-text-body)]">
          {status.lastSentAt && <>Último envio: {new Date(status.lastSentAt).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' })}. </>}
          {status.queued > 0 && <>{status.queued} e-mail(s) na fila. </>}
          {status.lastError && <span className="font-medium text-red-700">{status.lastError}</span>}
        </p>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={busy}
          onClick={() => void save(config.enabled)}
          className="px-3 py-1.5 font-medium text-white bg-[var(--fw-accent)] rounded-md hover:bg-[var(--fw-accent-hover)] disabled:opacity-50"
        >
          Salvar e-mail
        </button>
        <button
          type="button"
          disabled={busy || dirty || !config.configured}
          title={dirty ? 'Salve antes de testar' : undefined}
          onClick={() =>
            void post('/notifications/email/test', {}, (d) =>
              d.rejected?.length ? `Enviado, mas o servidor recusou: ${d.rejected.join(', ')}` : 'E-mail de teste enviado. Confira a caixa de entrada.'
            )
          }
          className="inline-flex items-center gap-1.5 px-3 py-1.5 font-medium text-[var(--fw-text-body)] bg-white border border-[var(--fw-border-strong)] rounded-md hover:bg-[var(--fw-bg)] disabled:opacity-50"
        >
          <Send className="w-3.5 h-3.5" aria-hidden="true" />
          Enviar teste
        </button>
        {dirty && <span className="text-[var(--fw-text-muted)]">Há alterações não salvas.</span>}
      </div>
    </div>
  );
}
