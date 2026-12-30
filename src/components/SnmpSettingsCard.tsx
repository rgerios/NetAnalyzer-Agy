import { useState, type FormEvent } from 'react';
import { Activity } from 'lucide-react';
import type { AuditOverview, FirewallConnectionPublic, FirewallVendor } from '../types.ts';
import { vendorApiUrl } from '../utils/vendorApi.ts';

interface SnmpSettingsCardProps {
  vendor: FirewallVendor;
  connection: FirewallConnectionPublic;
  onOverviewUpdated: (next: AuditOverview) => void;
}

const FIELD =
  'w-full px-3 py-2 text-xs border border-[var(--fw-border-strong)] rounded-md bg-[var(--fw-bg-input)] focus:outline-none focus:ring-2 focus:ring-[var(--fw-accent-mid)]';
const LABEL = 'block text-xs font-medium text-[var(--fw-text-body)] mb-1';

/** Leitura contínua por SNMP: CPU, memória, conexões e banda por interface a cada 15 s. */
export function SnmpSettingsCard({ vendor, connection, onOverviewUpdated }: SnmpSettingsCardProps) {
  const saved = connection.snmp;
  const [enabled, setEnabled] = useState(saved?.enabled ?? true);
  const [version, setVersion] = useState<'2c' | '3'>(saved?.version ?? '3');
  const [port, setPort] = useState(String(saved?.port ?? 161));
  const [user, setUser] = useState(saved?.user ?? '');
  const [level, setLevel] = useState(saved?.level ?? 'authPriv');
  const [authProtocol, setAuthProtocol] = useState(saved?.authProtocol ?? 'sha');
  const [privProtocol, setPrivProtocol] = useState(saved?.privProtocol ?? 'aes');
  const [authKey, setAuthKey] = useState('');
  const [privKey, setPrivKey] = useState('');
  const [community, setCommunity] = useState('');
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFeedback(null);
    try {
      const res = await fetch(vendorApiUrl(vendor, '/snmp'), {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled, version, port: Number(port), user, level, authProtocol, privProtocol, authKey, privKey, community }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ ok: false, text: data.error || 'Não foi possível salvar o SNMP.' });
        return;
      }
      setAuthKey('');
      setPrivKey('');
      setCommunity('');
      if (data.overview) onOverviewUpdated(data.overview);
      if (data.testError) {
        setFeedback({ ok: false, text: `Configuração salva, mas o teste falhou. ${data.testError}` });
      } else if (data.test) {
        const t = data.test as { cpuPercent: number | null; memoryPercent: number | null; activeConnections: number | null; interfaces: number };
        const pct = (v: number | null) => (v === null ? 'não informada' : `${v}%`);
        setFeedback({
          ok: true,
          text: `Funcionou. CPU ${pct(t.cpuPercent)}, memória ${pct(t.memoryPercent)}, conexões ${t.activeConnections?.toLocaleString('pt-BR') ?? 'não informadas'}, ${t.interfaces} interfaces lidas.`,
        });
      } else {
        setFeedback({ ok: true, text: 'SNMP desligado. A leitura continua pela API, a cada minuto.' });
      }
    } catch {
      setFeedback({ ok: false, text: 'Sem resposta do servidor. Tente de novo.' });
    } finally {
      setBusy(false);
    }
  };

  const keep = (has?: boolean) => (has ? 'Salva (vazio = manter)' : '');

  return (
    <form onSubmit={submit} className="bg-white border border-[var(--fw-border)] rounded-lg p-6 space-y-4">
      <div className="pb-3 border-b border-[var(--fw-border-soft)]">
        <h2 className="text-sm font-semibold text-[var(--fw-heading)] inline-flex items-center gap-2">
          <Activity className="w-4 h-4 text-[var(--fw-accent)]" aria-hidden="true" />
          Leitura contínua por SNMP
        </h2>
        <p className="text-xs text-[var(--fw-text-muted)] mt-1">
          Lê CPU, memória, conexões e banda por interface a cada 15 segundos
          {vendor === 'fortigate' ? ', além de VPNs, SD-WAN, cluster, disco e sensores a cada minuto' : ''}, no mesmo endereço da conexão da API
          {connection.host ? ` (${connection.host})` : ''}.
        </p>
      </div>

      <label className="flex items-center gap-2 text-xs text-[var(--fw-text-body)] cursor-pointer">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} className="accent-[var(--fw-accent)]" />
        Ligar a leitura por SNMP
      </label>

      <div className="grid grid-cols-2 gap-3">
        <label>
          <span className={LABEL}>Versão</span>
          <select value={version} onChange={(e) => setVersion(e.target.value === '2c' ? '2c' : '3')} className={FIELD}>
            <option value="3">v3 (recomendada)</option>
            <option value="2c">v2c (sem criptografia)</option>
          </select>
        </label>
        <label>
          <span className={LABEL}>Porta UDP</span>
          <input type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} className={FIELD} />
        </label>
      </div>

      {version === '2c' ? (
        <label className="block">
          <span className={LABEL}>Community de leitura{vendor === 'sonicwall' ? ' (Get Community Name)' : ''}</span>
          <input type="password" autoComplete="new-password" value={community} onChange={(e) => setCommunity(e.target.value)} placeholder={keep(saved?.hasCommunity)} className={FIELD} />
        </label>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label>
            <span className={LABEL}>Usuário SNMPv3</span>
            <input type="text" autoComplete="off" value={user} onChange={(e) => setUser(e.target.value)} className={FIELD} />
          </label>
          <label>
            <span className={LABEL}>Nível de segurança</span>
            <select value={level} onChange={(e) => setLevel(e.target.value === 'authNoPriv' ? 'authNoPriv' : 'authPriv')} className={FIELD}>
              <option value="authPriv">Authentication and Privacy</option>
              <option value="authNoPriv">Authentication Only</option>
            </select>
          </label>
          <label>
            <span className={LABEL}>Autenticação</span>
            <select value={authProtocol} onChange={(e) => setAuthProtocol(e.target.value as 'sha' | 'sha256' | 'md5')} className={FIELD}>
              <option value="sha">SHA1</option>
              <option value="sha256">SHA256</option>
              <option value="md5">MD5</option>
            </select>
          </label>
          <label>
            <span className={LABEL}>Senha de autenticação</span>
            <input type="password" autoComplete="new-password" value={authKey} onChange={(e) => setAuthKey(e.target.value)} placeholder={keep(saved?.hasAuthKey)} className={FIELD} />
          </label>
          {level === 'authPriv' && (
            <>
              <label>
                <span className={LABEL}>Criptografia</span>
                <select value={privProtocol} onChange={(e) => setPrivProtocol(e.target.value === 'des' ? 'des' : 'aes')} className={FIELD}>
                  <option value="aes">AES</option>
                  <option value="des">DES</option>
                </select>
              </label>
              <label>
                <span className={LABEL}>Senha de criptografia</span>
                <input type="password" autoComplete="new-password" value={privKey} onChange={(e) => setPrivKey(e.target.value)} placeholder={keep(saved?.hasPrivKey)} className={FIELD} />
              </label>
            </>
          )}
        </div>
      )}

      {feedback && (
        <div
          role="status"
          className={`p-3 rounded-md border text-xs ${
            feedback.ok
              ? 'bg-[var(--fw-surface)] border-[var(--fw-border-strong)] text-[var(--fw-heading)]'
              : 'bg-red-50 border-red-200 text-red-800'
          }`}
        >
          {feedback.text}
        </div>
      )}

      <div className="flex items-center justify-between gap-3">
        <span className="text-[11px] text-[var(--fw-text-muted)]">
          {vendor === 'fortigate'
            ? 'No FortiGate: System → SNMP (ligue o agente, crie o usuário ou a community e inclua o IP deste servidor) e marque SNMP em Administrative Access na interface por onde ele chega'
            : 'No SonicWall: Device → Settings → SNMP, e libere SNMP na interface ou VPN por onde este servidor chega'}
        </span>
        <button
          type="submit"
          disabled={busy}
          className="px-4 py-2 text-xs font-medium text-white bg-[var(--fw-accent)] rounded-md hover:bg-[var(--fw-accent-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
        >
          {busy ? 'Testando...' : 'Salvar e testar'}
        </button>
      </div>
    </form>
  );
}
