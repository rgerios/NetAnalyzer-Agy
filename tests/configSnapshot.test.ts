import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { networkInterfaces } from 'node:os';
import { after, before, describe, it } from 'node:test';
import pg from 'pg';
import { createConfigHistory } from '../server/configHistory.ts';
import { diffSection, listItems, redactSecrets, sealSection, snapshotDay, summarizeDiffs } from '../server/configSnapshot.ts';
import { PostgresStore } from '../server/database.ts';
import { classifyPolicies, parseSonicOsJson, UNKNOWN_TARGET } from '../server/parsers.ts';
import { fetchSonicOsConfig } from '../server/sonicosClient.ts';

const rule = (name: string, source: unknown, destination: unknown, service: unknown, extra = {}) => ({
  ipv4: { uuid: `u-${name}`, name, from: 'LAN', to: 'WAN', action: 'allow', enable: true, source, destination, service, ...extra },
});
const ANY = { address: { any: true } };

describe('leitura das regras do SonicOS', () => {
  const read = (s: unknown, d: unknown, v: unknown, extra = {}) =>
    parseSonicOsJson({ access_rules: [rule('r', s, d, v, extra)] }, 'api').rules[0];

  it('entende os formatos aninhados de origem, destino e serviço', () => {
    const cases: Array<[unknown, unknown, unknown, string[]]> = [
      [ANY, ANY, { any: true }, ['Any', 'Any', 'Any']],
      [{ address: { name: 'SRV' }, port: { any: true } }, { address: { group: 'GRP' } }, { group: 'Web' }, ['SRV', 'GRP', 'Web']],
      [{ address_object: { ipv4: 'SRV' } }, { address_group: { ipv4: 'GRP' } }, { name: 'HTTPS' }, ['SRV', 'GRP', 'HTTPS']],
      [{ name: 'SRV' }, 'X', 'any', ['SRV', 'X', 'Any']],
    ];
    for (const [s, d, v, want] of cases) {
      const r = read(s, d, v);
      assert.deepEqual([r.source, r.destination, r.service], want);
    }
  });

  it('formato desconhecido nunca vira Any nem gera achado', () => {
    const r = read({ algo_novo: { x: 1 } }, ANY, { any: true });
    assert.equal(r.source, UNKNOWN_TARGET);
    const { rules } = parseSonicOsJson({ access_rules: [rule('ampla', ANY, ANY, { any: true }), rule('nova', { algo: 1 }, ANY, { any: true })] }, 'api');
    assert.notEqual(classifyPolicies(rules, []).rules[1].status, 'shadowed');
  });

  it('regra com acertos no firewall, ou coberta só por regra restrita, não é sombreada', () => {
    const wide = rule('ampla', ANY, ANY, { any: true });
    const target = rule('alvo', { address: { name: 'SRV' } }, ANY, { any: true });
    const status = (first: unknown, hits: number) => {
      const { rules } = parseSonicOsJson({ access_rules: [first, target] }, 'api');
      rules[1].applianceHits = hits;
      return classifyPolicies(rules, []).rules[1].status;
    };
    assert.equal(status(wide, 0), 'shadowed');
    assert.equal(status(wide, 10), 'active');
    const limited = rule('ampla', ANY, ANY, { any: true }, { users: { included: { group: 'TI' }, excluded: { none: true } }, schedule: { always_on: true } });
    assert.notEqual(status(limited, 0), 'shadowed');
  });
});

describe('snapshot da configuração', () => {
  it('remove segredos sem mexer em campos comuns', () => {
    assert.deepEqual(
      redactSecrets({ name: 'VPN', auth_method: { shared_secret: { shared_secret: 'abc' } }, password: 'x', password_required: true, key_exchange: 'g2', bgp_key: 'k' }),
      { name: 'VPN', auth_method: { shared_secret: { shared_secret: '[removido]' } }, password: '[removido]', password_required: true, key_exchange: 'g2', bgp_key: '[removido]' }
    );
  });

  it('o hash ignora ordem de chaves e de objetos, mas não a ordem das regras', () => {
    const seal = (key: string, items: Array<Record<string, unknown>>) => sealSection({ key, status: 'ok', items, parts: '1' }).hash;
    assert.equal(seal('zones', [{ name: 'A', x: 1 }, { name: 'B' }]), seal('zones', [{ name: 'B' }, { x: 1, name: 'A' }]));
    assert.notEqual(seal('access_rules', [{ name: 'A' }, { name: 'B' }]), seal('access_rules', [{ name: 'B' }, { name: 'A' }]));
  });

  it('compara campo a campo, avisa regra aberta e mudança de ordem', () => {
    const a = [rule('A', { address: { name: 'SRV' } }, ANY, { any: true }), rule('B', ANY, ANY, { name: 'DNS' }), rule('C', ANY, ANY, { name: 'X' })];
    const b = [rule('B', ANY, ANY, { name: 'DNS' }), rule('A', ANY, ANY, { any: true }), rule('D', ANY, ANY, { name: 'Y' })];
    const d = diffSection('access_rules', a, b);
    assert.deepEqual(d.totals, { added: 1, removed: 1, modified: 1 });
    assert.equal(d.reordered, true);
    const mod = d.items.find((i) => i.kind === 'modified');
    assert.equal(mod?.opened, true);
    assert.deepEqual(mod?.fields, [{ path: 'source', before: 'SRV', after: 'Any' }]);
    // Objeto trocado por grupo de mesmo nome, ou só a porta de origem: a mudança não pode sumir
    const only = (x: unknown, y: unknown) => diffSection('access_rules', [rule('A', x, ANY, { any: true })], [rule('A', y, ANY, { any: true })]).items[0].fields;
    assert.equal(only({ address: { name: 'S' } }, { address: { group: 'S' } }).length, 2);
    assert.deepEqual(only({ ...ANY, port: { any: true } }, { ...ANY, port: { name: 'P' } }), [{ path: 'source.port', before: 'Any', after: 'P' }]);
    assert.deepEqual(summarizeDiffs([d]).opened, ['A (LAN → WAN)']);
  });

  it('distingue lista vazia de resposta sem lista; dia no fuso de Brasília', () => {
    assert.deepEqual(listItems({ zones: [] }), []);
    assert.equal(listItems({ status: { success: true } }), null);
    assert.equal(listItems({ status: { success: false }, zones: [] }), null);
    assert.equal(snapshotDay(new Date('2026-01-02T01:00:00Z')), '2026-01-01');
  });
});

function mockFirewall(state: { rules: unknown[]; vpnStatus: number; objects: unknown[]; calls: string[] }) {
  return new Promise<{ server: http.Server; port: number }>((resolve) => {
    const server = http
      .createServer((req, res) => {
        state.calls.push(`${req.method} ${req.url}`);
        res.setHeader('Content-Type', 'application/json');
        const url = (req.url ?? '').replace('/api/sonicos', '');
        const send = (code: number, body: unknown) => {
          res.statusCode = code;
          res.end(JSON.stringify(body));
        };
        if (url === '/auth') return send(200, {});
        if (url === '/access-rules/ipv4') return send(200, { access_rules: state.rules });
        if (url === '/address-objects/ipv4') return send(200, { address_objects: state.objects });
        if (url === '/vpn/policies/ipv4/site-to-site') {
          return send(state.vpnStatus, state.vpnStatus === 200 ? { vpn_policies: [{ ipv4: { name: 'Filial', shared_secret: 'segredo123' } }] } : {});
        }
        return send(404, {});
      })
      .listen(0, '0.0.0.0', () => resolve({ server, port: (server.address() as AddressInfo).port }));
  });
}

it('coleta por categoria: falha não vira lista vazia e a sessão é encerrada', async () => {
  const state = { rules: [rule('A', ANY, ANY, { any: true })], vpnStatus: 403, objects: [], calls: [] as string[] };
  const { server, port } = await mockFirewall(state);
  const params = { host: '127.0.0.1', port, protocol: 'http' as const, username: 'u', password: 'p', ignoreTlsErrors: false };
  try {
    const by = new Map((await fetchSonicOsConfig(params)).map((s) => [s.key, s]));
    assert.equal(by.get('access_rules')?.items.length, 1);
    assert.equal(by.get('vpn_policies')?.status, 'error');
    assert.equal(by.get('zones')?.status, 'unavailable');
    assert.equal(by.get('address_objects')?.status, 'ok');
    assert.equal(by.get('address_objects')?.parts, '1000');
    assert.equal(state.calls.at(-1), 'DELETE /api/sonicos/auth');
    assert.ok(state.calls.every((c) => c.startsWith('GET') || c.endsWith('/auth')), 'só leitura');
  } finally {
    server.close();
  }
});

const URL_PG = process.env.TEST_DATABASE_URL;
// Loopback é bloqueado de propósito (SSRF): o firewall simulado atende no IP privado da máquina
const LAN_IP = Object.values(networkInterfaces()).flat().find((i) => i && !i.internal && i.family === 'IPv4')?.address;
describe('histórico no PostgreSQL', { skip: !URL_PG || !LAN_IP }, () => {
  const SITE = 'it-config-site';
  let store: PostgresStore;
  let pool: pg.Pool;
  before(async () => {
    store = new PostgresStore(URL_PG);
    await store.init();
    pool = new pg.Pool({ connectionString: URL_PG });
    await pool.query('DELETE FROM sites WHERE id = $1', [SITE]);
    await pool.query(
      `INSERT INTO sites (id, vendor, name, connection_json, appliance_json, telemetry_json, alert_settings_json, created_at, updated_at)
       VALUES ($1, 'sonicwall', 'Teste', '{}', '{}', '{}', '{}', now(), now())`,
      [SITE]
    );
  });
  after(async () => {
    await pool.query('DELETE FROM sites WHERE id = $1', [SITE]);
    await pool.end();
    await store.close();
  });

  it('um por dia, sem duplicar conteúdo, sem segredo no banco e com limpeza por idade', async () => {
    const state = { rules: [rule('A', { address: { name: 'SRV' } }, ANY, { any: true })], vpnStatus: 200, objects: [{ ipv4: { name: 'SRV', host: { ip: '10.0.0.1' } } }], calls: [] as string[] };
    const { server, port } = await mockFirewall(state);
    const site = {
      id: SITE, name: 'Teste', autoSyncMinutes: 5, lastSyncError: null, lastSyncAttemptAt: new Date().toISOString(), appliance: { dataSource: 'api' },
      connection: { host: LAN_IP, port, protocol: 'http', username: 'u', passwordEncrypted: 'x', ignoreTlsErrors: false },
    };
    const lock = { syncing: false };
    const history = createConfigHistory({
      vendor: 'sonicwall', fetchConfig: (s, password) => fetchSonicOsConfig({ ...s.connection, password }),
      router: () => { throw new Error('sem rotas'); }, pgStore: store, sites: () => [site] as never, siteFor: () => site as never,
      asyncRoute: (h) => h as never, lock: () => lock, decryptSecret: () => 'p', onSnapshot: () => undefined,
    });

    const count = async (t: string) => Number((await pool.query(`SELECT count(*) AS n FROM ${t} WHERE site_id = $1`, [SITE])).rows[0].n);
    try {
      await history.runDue();
      const first = await store.listConfigSnapshots(SITE);
      assert.equal(first.length, 1, JSON.stringify(first));
      assert.equal(first[0].changes, null);
      await history.runDue();
      assert.equal(await count('config_snapshots'), 1, 'um por dia');
      const blobs = await count('config_blobs');

      // Dia seguinte sem mudança: só a linha do índice
      const yesterday = async () => {
        await pool.query(`UPDATE config_snapshots SET day = day - 1, taken_at = taken_at - interval '1 day' WHERE site_id = $1`, [SITE]);
        const l = history.latest(SITE);
        if (l) l.day = '2000-01-01';
      };
      await yesterday();
      await history.runDue();
      assert.equal(await count('config_blobs'), blobs);
      assert.deepEqual(history.latest(SITE)?.changes, { sections: {}, opened: [] });

      // Regra aberta para Any e VPN que falhou: a VPN não aparece como apagada
      await yesterday();
      state.rules = [rule('A', ANY, ANY, { any: true })];
      state.vpnStatus = 403;
      await history.runDue();
      const changes = history.latest(SITE)?.changes;
      assert.deepEqual(Object.keys(changes?.sections ?? {}), ['access_rules']);
      assert.equal(changes?.opened.length, 1);
      assert.equal(lock.syncing, false);

      const { rows } = await pool.query('SELECT content FROM config_blobs WHERE site_id = $1', [SITE]);
      const { gunzipSync } = await import('node:zlib');
      assert.ok(rows.every((r) => !gunzipSync(r.content).toString().includes('segredo123')));

      await pool.query(`UPDATE config_snapshots SET day = day - 400, taken_at = taken_at - interval '400 days' WHERE site_id = $1 AND id <> $2`, [SITE, history.latest(SITE)?.id]);
      await store.purgeConfigSnapshots(SITE);
      assert.equal(await count('config_snapshots'), 1);
      assert.equal(await count('config_blobs'), 2, 'só regras e objetos do snapshot que ficou');
    } finally {
      server.close();
    }
  });
});
