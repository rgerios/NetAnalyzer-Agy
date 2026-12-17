import { useEffect, useState } from 'react';
import { Trash2, UserPlus, Users, X } from 'lucide-react';
import type { FirewallVendor, UserAccount } from '../types.ts';

interface UsersManagerModalProps {
  currentUsername: string | null;
  onClose: () => void;
}

const VENDOR_LABEL: Record<FirewallVendor, string> = {
  sonicwall: 'SonicWall',
  fortigate: 'FortiGate',
  aws: 'AWS',
};
const ALL_VENDORS: FirewallVendor[] = ['sonicwall', 'fortigate', 'aws'];

function VendorCheckboxes({
  value,
  onChange,
}: {
  value: FirewallVendor[];
  onChange: (next: FirewallVendor[]) => void;
}) {
  return (
    <div className="flex flex-wrap gap-3">
      {ALL_VENDORS.map((v) => (
        <label key={v} className="inline-flex items-center gap-1.5 text-xs text-[var(--fw-text-body)]">
          <input
            type="checkbox"
            checked={value.includes(v)}
            onChange={(e) =>
              onChange(e.target.checked ? [...value, v] : value.filter((x) => x !== v))
            }
            className="rounded border-[var(--fw-border-strong)]"
          />
          {VENDOR_LABEL[v]}
        </label>
      ))}
    </div>
  );
}

export function UsersManagerModal({ currentUsername, onClose }: UsersManagerModalProps) {
  const [users, setUsers] = useState<UserAccount[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<'admin' | 'viewer'>('viewer');
  const [newVendors, setNewVendors] = useState<FirewallVendor[]>(['sonicwall']);
  const [creating, setCreating] = useState(false);

  const load = async () => {
    setError(null);
    try {
      const res = await fetch('/api/auth/users');
      const data = (await res.json()) as { users?: UserAccount[]; error?: string };
      if (!res.ok) {
        setError(data.error || 'Erro ao carregar usuários.');
        return;
      }
      setUsers(data.users ?? []);
    } catch {
      setError('Erro de rede ao carregar usuários.');
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setCreating(true);
    try {
      const res = await fetch('/api/auth/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: newUsername,
          password: newPassword,
          role: newRole,
          vendors: newRole === 'viewer' ? newVendors : ALL_VENDORS,
        }),
      });
      const data = (await res.json()) as { error?: string };
      if (!res.ok) {
        setError(data.error || 'Erro ao criar usuário.');
        return;
      }
      setNewUsername('');
      setNewPassword('');
      setNewRole('viewer');
      setNewVendors(['sonicwall']);
      await load();
    } finally {
      setCreating(false);
    }
  };

  const updateAccess = async (username: string, role: 'admin' | 'viewer', vendors: FirewallVendor[]) => {
    setError(null);
    const res = await fetch(`/api/auth/users/${encodeURIComponent(username)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ role, vendors }),
    });
    const data = (await res.json()) as { error?: string };
    if (!res.ok) {
      setError(data.error || 'Erro ao atualizar usuário.');
      return;
    }
    await load();
  };

  const handleDelete = async (username: string) => {
    if (!confirm(`Remover o acesso de "${username}"? Essa ação não tem volta.`)) return;
    setError(null);
    const res = await fetch(`/api/auth/users/${encodeURIComponent(username)}`, { method: 'DELETE' });
    const data = (await res.json()) as { error?: string };
    if (!res.ok) {
      setError(data.error || 'Erro ao remover usuário.');
      return;
    }
    await load();
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/45 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Gerenciar Usuários"
    >
      <div className="w-full max-w-2xl max-h-[85vh] overflow-y-auto bg-white border border-[var(--fw-border)] rounded-lg">
        <div className="px-5 py-3.5 bg-[var(--fw-surface)] border-b border-[var(--fw-border)] flex items-center justify-between sticky top-0">
          <div className="flex items-center gap-2">
            <Users className="w-4 h-4 text-[var(--fw-accent)]" />
            <h2 className="text-sm font-semibold text-[var(--fw-heading)]">Gerenciar Usuários</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fechar janela"
            className="p-1 text-[var(--fw-text-muted)] hover:text-[var(--fw-heading)] rounded"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-5">
          <p className="text-xs text-[var(--fw-text-muted)]">
            Um usuário "Somente leitura" vê o painel mas não cria, altera nem apaga nada — nem localidades,
            configurações, regras ou logs. Escolha quais ambientes ele enxerga (SonicWall, FortiGate, AWS ou mais de um).
          </p>

          {error && (
            <div className="p-3 rounded-md border text-xs bg-red-50 border-red-200 text-red-800">{error}</div>
          )}

          <form onSubmit={(e) => void handleCreate(e)} className="p-4 border border-[var(--fw-border-strong)] rounded-md space-y-3 bg-[var(--fw-surface-alt)]">
            <p className="text-xs font-semibold text-[var(--fw-heading)] inline-flex items-center gap-1.5">
              <UserPlus className="w-3.5 h-3.5" />
              Novo usuário
            </p>
            <div className="grid sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-[var(--fw-text-body)] mb-1">Usuário</label>
                <input
                  type="text"
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  required
                  minLength={3}
                  autoComplete="off"
                  className="w-full px-3 py-2 text-xs border border-[var(--fw-border-strong)] rounded-md bg-white focus:outline-none focus:ring-2 focus:ring-[var(--fw-accent-mid)]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-[var(--fw-text-body)] mb-1">Senha (mín. 10 caracteres)</label>
                <input
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  required
                  minLength={10}
                  autoComplete="new-password"
                  className="w-full px-3 py-2 text-xs border border-[var(--fw-border-strong)] rounded-md bg-white focus:outline-none focus:ring-2 focus:ring-[var(--fw-accent-mid)]"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-4">
              <label className="inline-flex items-center gap-1.5 text-xs text-[var(--fw-text-body)]">
                <input type="radio" checked={newRole === 'viewer'} onChange={() => setNewRole('viewer')} />
                Somente leitura
              </label>
              <label className="inline-flex items-center gap-1.5 text-xs text-[var(--fw-text-body)]">
                <input type="radio" checked={newRole === 'admin'} onChange={() => setNewRole('admin')} />
                Administrador (acesso total)
              </label>
            </div>

            {newRole === 'viewer' && (
              <div>
                <p className="text-xs font-medium text-[var(--fw-text-body)] mb-1">Ambientes liberados</p>
                <VendorCheckboxes value={newVendors} onChange={setNewVendors} />
              </div>
            )}

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={creating}
                className="px-4 py-2 text-xs font-medium text-white bg-[var(--fw-accent)] rounded-md hover:bg-[var(--fw-accent-hover)] disabled:opacity-50"
              >
                {creating ? 'Criando...' : 'Criar usuário'}
              </button>
            </div>
          </form>

          <div className="space-y-2">
            <p className="text-xs font-semibold text-[var(--fw-heading)]">Usuários cadastrados</p>
            {users === null ? (
              <p className="text-xs text-[var(--fw-text-muted)]">Carregando...</p>
            ) : (
              users.map((u) => (
                <div
                  key={u.username}
                  className="p-3 border border-[var(--fw-border)] rounded-md flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0">
                    <p className="text-xs font-semibold text-[var(--fw-heading)] truncate">
                      {u.username}
                      {u.username === currentUsername && (
                        <span className="ml-1.5 text-[10px] font-normal text-[var(--fw-text-subtle)]">(você)</span>
                      )}
                    </p>
                    <p className="text-[11px] text-[var(--fw-text-subtle)]">
                      {u.role === 'admin' ? 'Administrador' : `Somente leitura · ${u.vendors.map((v) => VENDOR_LABEL[v]).join(', ') || 'nenhum ambiente'}`}
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <label className="inline-flex items-center gap-1.5 text-[11px] text-[var(--fw-text-body)]">
                      <input
                        type="checkbox"
                        checked={u.role === 'admin'}
                        onChange={(e) => void updateAccess(u.username, e.target.checked ? 'admin' : 'viewer', u.vendors)}
                      />
                      Admin
                    </label>
                    {u.role === 'viewer' && (
                      <VendorCheckboxes value={u.vendors} onChange={(next) => void updateAccess(u.username, 'viewer', next)} />
                    )}
                    <button
                      type="button"
                      onClick={() => void handleDelete(u.username)}
                      title="Remover usuário"
                      aria-label={`Remover ${u.username}`}
                      className="p-1.5 text-red-700 bg-white border border-red-200 rounded hover:bg-red-50"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="flex justify-end pt-2 border-t border-[var(--fw-border)]">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-2 text-xs font-medium text-[var(--fw-text-body)] bg-white border border-[var(--fw-border-strong)] rounded-md hover:bg-[var(--fw-bg)]"
            >
              Fechar
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
