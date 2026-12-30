import { promisify } from 'node:util';
import { gunzip, gzip } from 'node:zlib';
import type express from 'express';
import type { Router } from 'express';
import { appLog } from './appLogger.ts';
import {
  diffSection,
  sealSection,
  sectionLabel,
  snapshotDay,
  summarizeDiffs,
  type CollectedSection,
  type Item,
} from './configSnapshot.ts';
import type { PostgresStore } from './database.ts';
import { assertSafeApplianceTarget } from './securityGuards.ts';
import type { FirewallVendor } from './types.ts';
import type { ConfigSectionDiff, ConfigSectionSummary, ConfigSnapshotInfo, FirewallSiteRecord } from './types.ts';

const zip = promisify(gzip);
const unzip = promisify(gunzip);
const RETRY_MS = 60 * 60_000;
const MAX_ITEMS_PER_SECTION = 500;

interface Deps {
  vendor: FirewallVendor;
  /** Lê a configuração do firewall por categoria. */
  fetchConfig: (site: FirewallSiteRecord, secret: string) => Promise<CollectedSection[]>;
  router: () => Router;
  pgStore: PostgresStore;
  sites: () => FirewallSiteRecord[];
  siteFor: (req: express.Request) => FirewallSiteRecord;
  asyncRoute: (h: (req: express.Request, res: express.Response) => Promise<void>) => express.RequestHandler;
  /** Mesma trava da sincronização: o SonicOS derruba sessões simultâneas do mesmo usuário. */
  lock: (site: FirewallSiteRecord) => { syncing: boolean };
  decryptSecret: (enc: string | undefined) => string;
  onSnapshot: (site: FirewallSiteRecord) => void;
}

const comparable = (a: ConfigSectionSummary | undefined, b: ConfigSectionSummary | undefined) =>
  a?.status === 'ok' && b?.status === 'ok' && Boolean(a.hash && b.hash) && a.parts === b.parts;

/** Snapshot diário da configuração do firewall: coleta, gravação, comparação e rotas. */
export function createConfigHistory(deps: Deps) {
  const { pgStore } = deps;
  const latestBySite = new Map<string, ConfigSnapshotInfo | null>();
  const retryAt = new Map<string, number>();

  async function loadItems(siteId: string, hashes: string[]): Promise<Map<string, Item[]>> {
    const out = new Map<string, Item[]>();
    for (const [hash, content] of await pgStore.loadConfigBlobs(siteId, [...new Set(hashes)])) {
      out.set(hash, JSON.parse((await unzip(content)).toString('utf8')) as Item[]);
    }
    return out;
  }

  async function takeSnapshot(site: FirewallSiteRecord, trigger: 'auto' | 'manual'): Promise<ConfigSnapshotInfo> {
    const conn = site.connection;
    const rt = deps.lock(site);
    if (rt.syncing) throw new Error('Já existe uma leitura em andamento neste firewall. Tente de novo em um minuto.');
    if (!conn.host || !conn.passwordEncrypted) {
      throw new Error('Salve o endereço e a credencial da API em Localidades & Linux para gravar a configuração.');
    }
    rt.syncing = true;
    try {
      await assertSafeApplianceTarget({ host: conn.host, port: conn.port, protocol: conn.protocol });
      const collected = await deps.fetchConfig(site, deps.decryptSecret(conn.passwordEncrypted));

      const previous = await pgStore.listConfigSnapshots(site.id, 100);
      const sections: ConfigSectionSummary[] = [];
      const fresh = new Map<string, Item[]>();
      const blobs = new Map<string, Buffer>();
      const pairs: Array<{ key: string; before: string; after: string }> = [];
      for (const c of collected) {
        const base = { key: c.key, label: sectionLabel(c.key), status: c.status };
        if (c.status !== 'ok') {
          sections.push({ ...base, count: 0 });
          continue;
        }
        const sealed = sealSection(c);
        const summary = { ...base, count: sealed.count, hash: sealed.hash, parts: c.parts };
        sections.push(summary);
        // Se ontem esta categoria não foi lida, compara com o último dia em que foi
        const before = previous.map((p) => p.sections.find((s) => s.key === c.key)).find((s) => comparable(s, summary));
        if (before?.hash === sealed.hash) continue;
        if (before?.hash) pairs.push({ key: c.key, before: before.hash, after: sealed.hash });
        fresh.set(sealed.hash, JSON.parse(sealed.json) as Item[]);
        blobs.set(sealed.hash, await zip(sealed.json));
      }

      const old = await loadItems(site.id, pairs.map((p) => p.before));
      const diffs = pairs.flatMap((p) => {
        const before = old.get(p.before);
        const after = fresh.get(p.after);
        return before && after ? [diffSection(p.key, before, after)] : [];
      });
      const now = new Date();
      const snap: Omit<ConfigSnapshotInfo, 'id'> = {
        day: snapshotDay(now),
        takenAt: now.toISOString(),
        trigger,
        sections,
        changes: previous.length > 0 ? summarizeDiffs(diffs) : null,
      };
      const id = await pgStore.insertConfigSnapshot(site.id, snap, blobs);
      const info = { id, ...snap };
      latestBySite.set(site.id, info);
      retryAt.delete(site.id);
      await pgStore.purgeConfigSnapshots(site.id).catch(() => undefined);
      const missing = sections.filter((s) => s.status !== 'ok').map((s) => s.label);
      appLog.info(
        deps.vendor,
        'sync',
        `Snapshot da configuração de ${site.name} gravado`,
        `${sections.reduce((n, s) => n + s.count, 0)} item(ns)${missing.length ? `; não lidos: ${missing.join(', ')}` : ''}`
      );
      deps.onSnapshot(site);
      return info;
    } finally {
      rt.syncing = false;
    }
  }

  /** Chamado após cada rodada de sincronização: grava o primeiro snapshot do dia de cada firewall. */
  async function runDue(): Promise<void> {
    for (const site of deps.sites()) {
      try {
        if (!latestBySite.has(site.id)) {
          latestBySite.set(site.id, (await pgStore.listConfigSnapshots(site.id, 1))[0] ?? null);
        }
        if (latestBySite.get(site.id)?.day === snapshotDay(new Date())) continue;
        if ((retryAt.get(site.id) ?? 0) > Date.now()) continue;
        // Só depois de uma sincronização bem-sucedida: insistir com senha errada bloquearia o usuário
        if (site.autoSyncMinutes <= 0 || site.appliance.dataSource !== 'api') continue;
        if (site.lastSyncError || !site.lastSyncAttemptAt || !site.connection.passwordEncrypted) continue;
        if (deps.lock(site).syncing) continue;
        await takeSnapshot(site, 'auto');
      } catch (err) {
        retryAt.set(site.id, Date.now() + RETRY_MS);
        appLog.warn(
          deps.vendor,
          'sync',
          `Snapshot da configuração de ${site.name} falhou; nova tentativa em 1 hora`,
          err instanceof Error ? err.message : String(err)
        );
      }
    }
  }

  async function compare(siteId: string, from: ConfigSnapshotInfo, to: ConfigSnapshotInfo): Promise<ConfigSectionDiff[]> {
    const pairs = to.sections.map((after) => ({ after, before: from.sections.find((s) => s.key === after.key) }));
    const changed = pairs.filter((p) => comparable(p.before, p.after) && p.before?.hash !== p.after.hash);
    const items = await loadItems(siteId, changed.flatMap((p) => [p.before?.hash ?? '', p.after.hash ?? '']));
    return pairs.map(({ before, after }) => {
      const base = { key: after.key, label: after.label, totals: { added: 0, removed: 0, modified: 0 }, items: [] };
      if (!comparable(before, after)) {
        const never = before?.status !== 'ok' && after.status !== 'ok';
        return { ...base, notCompared: never ? 'Não lida em nenhum dos dois dias' : 'Não lida por completo em um dos dois dias' };
      }
      if (before?.hash === after.hash) return base;
      const a = items.get(before?.hash ?? '');
      const b = items.get(after.hash ?? '');
      if (!a || !b) return { ...base, notCompared: 'Conteúdo não encontrado no banco' };
      const diff = diffSection(after.key, a, b);
      return { ...diff, items: diff.items.slice(0, MAX_ITEMS_PER_SECTION) };
    });
  }

  function registerRoutes(): void {
    const router = deps.router();

    router.get(
      '/config-history',
      deps.asyncRoute(async (req, res) => {
        res.json({ snapshots: await pgStore.listConfigSnapshots(deps.siteFor(req).id) });
      })
    );

    router.post(
      '/config-history',
      deps.asyncRoute(async (req, res) => {
        const site = deps.siteFor(req);
        try {
          res.json({ snapshot: await takeSnapshot(site, 'manual') });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          appLog.warn(deps.vendor, 'sync', `Snapshot manual de ${site.name} falhou`, msg);
          res.status(502).json({ error: `Não foi possível gravar a configuração: ${msg}` });
        }
      })
    );

    router.get(
      '/config-history/diff',
      deps.asyncRoute(async (req, res) => {
        const site = deps.siteFor(req);
        const list = await pgStore.listConfigSnapshots(site.id);
        const from = list.find((s) => s.id === Number(req.query.from));
        const to = list.find((s) => s.id === Number(req.query.to));
        if (!from || !to) {
          res.status(404).json({ error: 'Snapshot não encontrado neste firewall.' });
          return;
        }
        res.json({ from, to, sections: await compare(site.id, from, to) });
      })
    );

    router.get(
      '/config-history/:id/download',
      deps.asyncRoute(async (req, res) => {
        if (res.locals.role === 'viewer') {
          res.status(403).json({ error: 'Só o administrador pode baixar a configuração completa.' });
          return;
        }
        const site = deps.siteFor(req);
        const snap = (await pgStore.listConfigSnapshots(site.id)).find((s) => s.id === Number(req.params.id));
        if (!snap) {
          res.status(404).json({ error: 'Snapshot não encontrado neste firewall.' });
          return;
        }
        const items = await loadItems(site.id, snap.sections.flatMap((s) => (s.hash ? [s.hash] : [])));
        const slug = site.name.normalize('NFD').replace(/[^a-zA-Z0-9]+/g, '-').replace(/^-+|-+$/g, '').toLowerCase() || 'firewall';
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename="config-${slug}-${snap.day}.json"`);
        res.send(
          JSON.stringify(
            {
              firewall: site.name,
              takenAt: snap.takenAt,
              aviso: 'Cópia para auditoria: senhas e chaves foram removidas. Não serve para restaurar o firewall.',
              notRead: snap.sections.filter((s) => s.status !== 'ok').map((s) => s.label),
              sections: Object.fromEntries(snap.sections.filter((s) => s.hash).map((s) => [s.key, items.get(s.hash ?? '') ?? []])),
            },
            null,
            2
          )
        );
      })
    );
  }

  return { runDue, registerRoutes, latest: (siteId: string) => latestBySite.get(siteId) ?? null };
}
