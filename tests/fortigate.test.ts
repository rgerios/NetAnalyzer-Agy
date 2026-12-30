import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import snmp from 'net-snmp';
import pg from 'pg';
import { DEFAULT_ALERT_SETTINGS, evaluateOverviewAlerts } from '../server/alertsEngine.ts';
import { diffSection, redactSecrets } from '../server/configSnapshot.ts';
import { PostgresStore } from '../server/database.ts';
import { fetchFortiOsAudit, fetchFortiOsConfig, fetchFortiOsLive } from '../server/fortigateClient.ts';
import { parseFortiGateSyslog } from '../server/fortigateParsers.ts';
import { accumulateSyslogHits, classifyPolicies } from '../server/parsers.ts';
import { buildPortStats } from '../server/portsEngine.ts';
import { readFortiGateSnmp } from '../server/snmpClient.ts';

const traffic = (extra: string, time = '10:00:00') =>
  `date=2026-12-30 time=${time} devname="F" devid="FG1" vd="root" type="traffic" subtype="forward" level="notice" sessionid=77 srcip=10.0.0.2 srcport=5000 srcintf="port2" dstip=8.8.8.8 dstport=443 dstintf="port1" proto=6 policyid=5 ${extra}`;
const interim = 'logid="0000000020" action="accept"';
const final = 'logid="0000000013" action="close"';
const bytes = (evs: Array<{ bytesSent: number; bytesRcvd: number }>) => evs.reduce((n, e) => n + e.bytesSent + e.bytesRcvd, 0);

describe('contagem dos logs do FortiGate', () => {
  const lines = [
    traffic(`${interim} sentbyte=100 rcvdbyte=10`, '10:00:00'),
    traffic(`${interim} sentbyte=200 rcvdbyte=20`, '10:02:00'),
    traffic(`${final} sentbyte=300 rcvdbyte=30`, '10:03:00'),
  ];

  it('sessão com logs parciais conta uma vez e não repete bytes, em qualquer ordem', () => {
    for (const text of [lines.join('\n'), [...lines].reverse().join('\n')]) {
      const evs = parseFortiGateSyslog(text, 'upload');
      assert.equal(bytes(evs), 330);
      const [p] = buildPortStats(evs).ports;
      assert.deepEqual([p.connections, p.bytes, p.blocked], [1, 330, 0]);
    }
  });

  it('acompanha a sessão entre pacotes UDP e aceita o número da sessão reutilizado', () => {
    const open = new Map();
    const evs = lines.flatMap((l) => parseFortiGateSyslog(l, 'udp', undefined, open));
    assert.equal(bytes(evs), 330);
    assert.equal(open.size, 0);
    parseFortiGateSyslog(lines[1], 'udp', undefined, open);
    const [again] = parseFortiGateSyslog(traffic(`${final} sentbyte=50 rcvdbyte=5`), 'udp', undefined, open);
    assert.deepEqual([bytes([again]), again.continued], [55, undefined]);
  });

  it('usa sentdelta quando o começo da sessão não foi visto', () => {
    const [ev] = parseFortiGateSyslog(traffic(`${interim} sentbyte=900 rcvdbyte=90 sentdelta=100 rcvddelta=10`), 'udp');
    assert.deepEqual([ev.bytesSent, ev.bytesRcvd, ev.continued], [100, 10, true]);
  });

  it('conexão encerrada com RST não é bloqueio; reset do IPS é', () => {
    const action = (l: string) => parseFortiGateSyslog(l, 'udp')[0].action;
    assert.equal(action(traffic('logid="0000000013" action="client-rst"')), 'allow');
    assert.equal(action(traffic('logid="0000000013" action="server-rst"')), 'allow');
    assert.equal(action(traffic('logid="0000000013" action="deny"')), 'deny');
    assert.equal(action('type="utm" subtype="ips" logid="0419016384" srcip=1.2.3.4 action="reset"'), 'reset');
  });

  it('separa NAT de origem e de destino', () => {
    const [d] = parseFortiGateSyslog(traffic(`${final} trandisp="dnat" tranip=10.9.9.9 tranport=8443`), 'udp');
    assert.deepEqual([d.natSrcIp, d.natDstIp, d.natDstPort], [null, '10.9.9.9', 8443]);
    const [s] = parseFortiGateSyslog(traffic(`${final} trandisp="snat" transip=200.1.1.1 transport=4000`), 'udp');
    assert.deepEqual([s.natSrcIp, s.natSrcPort, s.natDstIp], ['200.1.1.1', 4000, null]);
    const [n] = parseFortiGateSyslog(traffic(`${final} trandisp="noop" transip=0.0.0.0`), 'udp');
    assert.equal(n.natRuleRef, null);
  });
});

const list = (...names: string[]) => names.map((name) => ({ name, q_origin_key: name }));
const policy = (policyid: number, extra: Record<string, unknown> = {}) => ({
  policyid, q_origin_key: policyid, uuid: `u-${policyid}`, name: `P${policyid}`, status: 'enable', action: 'accept', schedule: 'always',
  srcintf: list('port2'), dstintf: list('port1'), srcaddr: list('LAN'), dstaddr: list('all'), service: list('HTTPS'), ...extra,
});
const soon = Math.floor(Date.now() / 1000) + 10 * 86400;

function mockData(): Record<string, unknown> {
  return {
    'monitor/system/status': { serial: 'FG100F', version: 'v7.4.4', build: 2662, results: { model_name: 'FortiGate', model: '100F' } },
    'monitor/system/resource/usage': { cpu: [{ current: 12 }], mem: [{ current: 40 }], session: [{ current: 999 }], disk: [{ current: 7 }], setuprate: [{ current: 3 }] },
    'cmdb/firewall/policy': [
      policy(1),
      policy(2, { srcintf: list('port1'), dstintf: list('port2'), srcaddr: list('all'), dstaddr: list('GRUPO-VIP') }),
      policy(3, { srcintf: list('port1'), dstintf: list('port2'), srcaddr: list('all'), service: list('ALL') }),
      policy(4, { srcaddr: [], dstaddr: [], 'internet-service': 'enable', 'internet-service-name': list('Microsoft-365') }),
      policy(5, { srcaddr: list('all'), service: list('ALL') }),
    ],
    'monitor/firewall/policy': [1, 2, 3, 4, 5].map((policyid) => ({ policyid, hit_count: 50, last_used: 1767000000 })),
    'cmdb/firewall/vip': [
      { name: 'VIP-WEB', extip: '200.1.1.1', extintf: 'port1', mappedip: [{ range: '10.0.0.5' }], q_ref: 1 },
      { name: 'VIP-SOLTO', extip: '200.1.1.2', extintf: 'any', mappedip: [{ range: '10.0.0.6' }], q_ref: 0 },
      { name: 'VIP-OUTRO', extip: '200.1.1.3', extintf: 'any', mappedip: [{ range: '10.0.0.7' }], q_ref: 2 },
    ],
    'cmdb/firewall/vipgrp': [{ name: 'GRUPO-VIP', member: list('VIP-WEB') }],
    'cmdb/firewall/ippool': [{ name: 'POOL-A', startip: '200.1.1.9', endip: '200.1.1.9', q_ref: 0 }],
    'cmdb/firewall/central-snat-map': [
      { policyid: 1, status: 'enable', srcintf: list('port2'), dstintf: list('port1'), 'orig-addr': list('all'), 'dst-addr': list('all') },
      { policyid: 2, status: 'enable', srcintf: list('port2'), dstintf: list('port1'), 'orig-addr': list('all'), 'dst-addr': list('all') },
    ],
    'monitor/firewall/central-snat-map': [{ policyid: 2, hit_count: 8 }],
    'cmdb/system/settings': { 'central-nat': 'disable' },
    'monitor/system/interface': Object.fromEntries([
      ...Array.from({ length: 20 }, (_, i) => [`port${i + 1}`, { name: `port${i + 1}`, link: i < 3, speed: 1000, ip: `10.0.${i}.1`, rx_bytes: i < 3 ? 1000 : 0, tx_bytes: 0 }]),
      ['ssl.root', { name: 'ssl.root', link: true }],
    ]),
    'cmdb/system/interface': [{ name: 'port1', role: 'undefined', type: 'physical' }, { name: 'port3', role: 'wan', type: 'physical' }, { name: 'port4', role: 'lan', type: 'physical', status: 'down' }],
    'cmdb/system/sdwan': { status: 'disable', members: [] },
    'monitor/router/ipv4': [{ ip_mask: '0.0.0.0/0', interface: 'port1', distance: 10 }],
    'monitor/vpn/ipsec': [{ name: 'MATRIZ', rgwy: '1.1.1.1', incoming_bytes: 5, outgoing_bytes: 6, proxyid: [{ status: 'down' }, { status: 'up' }] }],
    'monitor/vpn/ssl': [{ user_name: 'ana' }],
    'monitor/license/status': { antivirus: { status: 'licensed', expires: soon }, forticare: { status: 'registered', support: { hardware: { status: 'licensed', expires: 1700000000 } } } },
    'monitor/web-ui/state': { utc_last_reboot: 1_000_000, snapshot_utc_time: 8_200_000 },
    'cmdb/system/ha': { mode: 'a-p', password: 'ENC abc' },
    'monitor/virtual-wan/health-check': { PING: { port1: { status: 'up', latency: 12.5, jitter: 1, packet_loss: 0 }, port3: { status: 'down' } } },
    'monitor/system/sensor-info': [{ name: 'CPU Temp', type: 'temperature', value: 61, alarm: false }],
  };
}

async function mockForti(data: Record<string, unknown>) {
  const server = http.createServer((req, res) => {
    const path = (req.url ?? '').split('?')[0].replace('/api/v2/', '');
    const hit = data[path];
    res.statusCode = hit === undefined ? 404 : typeof hit === 'number' ? hit : 200;
    const wrapped = hit && typeof hit === 'object' && !Array.isArray(hit) && 'serial' in hit ? hit : { results: hit };
    res.end(JSON.stringify(res.statusCode === 200 ? wrapped : {}));
  });
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
  const params = { host: '127.0.0.1', port: (server.address() as AddressInfo).port, protocol: 'http' as const, token: 't', ignoreTlsErrors: false };
  return { params, close: () => { server.closeAllConnections(); server.close(); } };
}

describe('API do FortiGate', () => {
  const data = mockData();
  let mock: Awaited<ReturnType<typeof mockForti>>;
  before(async () => { mock = await mockForti(data); });
  after(() => mock.close());

  it('traz todas as interfaces e acha a WAN pelo papel e pela rota padrão', async () => {
    const { telemetry } = await fetchFortiOsAudit(mock.params);
    assert.equal(telemetry.interfaces.length, 20);
    assert.deepEqual(telemetry.interfaces.filter((i) => i.role !== 'internal').map((i) => [i.name, i.role]), [['port1', 'wan-primary'], ['port3', 'wan-failover']]);
    const down = evaluateOverviewAlerts(telemetry, [], DEFAULT_ALERT_SETTINGS, 'fortigate').filter((a) => a.category === 'link-down');
    assert.deepEqual(down.map((a) => a.id), ['sdwan-down-PING-port3'], 'porta nunca usada não é queda');
  });

  it('lê uptime, VPN, licenças e saúde', async () => {
    const a = await fetchFortiOsAudit(mock.params);
    assert.deepEqual([a.uptimeSeconds, a.haRole, a.cpuPercent, a.activeConnections], [7200, 'a-p', 12, 999]);
    assert.deepEqual(a.telemetry.vpns.map((v) => [v.name, v.status, v.activeUsers]), [['MATRIZ', 'up', undefined], ['SSL VPN', 'up', 1]]);
    assert.deepEqual(a.telemetry.licenses.map((l) => [l.service, l.status]), [['ANTIVIRUS', 'expiring'], ['FORTICARE', 'active'], ['FORTICARE HARDWARE', 'expired']]);
    assert.deepEqual([a.telemetry.health?.diskPercent, a.telemetry.health?.sensors[0].value], [7, '61 °C']);
  });

  it('só dá como sem uso o que tem prova', async () => {
    const a = await fetchFortiOsAudit(mock.params);
    const { rules, nats } = classifyPolicies(a.rules, a.nats, { preferApplianceHits: true, wanInterfaces: ['port1', 'port3'] });
    assert.deepEqual(Object.fromEntries(nats.map((n) => [n.id, n.status])), {
      'VIP-VIP-WEB': 'active', 'VIP-VIP-SOLTO': 'orphaned', 'VIP-VIP-OUTRO': 'active', 'POOL-POOL-A': 'unused', 'SNAT-1': 'active', 'SNAT-2': 'active',
    });
    assert.equal(nats[0].transDestination, '10.0.0.5');
    assert.match(nats.find((n) => n.id === 'SNAT-1')!.findingReason, /não informa o contador/);
    assert.deepEqual(rules.map((r) => r.status), ['active', 'active', 'overpermissive', 'active', 'active'], 'saída da rede para a internet não é achado');
    assert.equal(rules[3].destination, 'Internet Service: Microsoft-365');
  });

  it('conta o uso só da política que o log cita', async () => {
    const { rules } = await fetchFortiOsAudit(mock.params);
    accumulateSyslogHits(rules, [], parseFortiGateSyslog(traffic(final), 'udp'), true);
    assert.deepEqual(rules.map((r) => r.syslogHits), [0, 0, 0, 0, 1]);
  });

  it('avisa o que não conseguiu ler em vez de devolver lista vazia', async () => {
    const broken = await mockForti({ ...mockData(), 'cmdb/firewall/vip': 500, 'monitor/firewall/policy': 403 });
    try {
      const a = await fetchFortiOsAudit(broken.params);
      assert.deepEqual(a.natsFailed, ['VIP-']);
    } finally {
      broken.close();
    }
  });

  it('faz a leitura leve de cada minuto', async () => {
    const r = await fetchFortiOsLive(mock.params);
    assert.deepEqual([r.cpuPercent, r.memoryPercent, r.activeConnections, r.sessionRate, r.interfaces.length], [12, 40, 999, 3, 20]);
    assert.deepEqual(r.sdwan?.map((l) => [l.iface, l.alive, l.latencyMs]), [['port1', true, 12.5], ['port3', false, null]]);
  });
});

describe('snapshot da configuração do FortiGate', () => {
  it('lê por categoria e distingue tabela ausente de falha', async () => {
    const mock = await mockForti({ ...mockData(), 'cmdb/router/static': 500, 'cmdb/system/admin': 403, 'cmdb/system/zone': [] });
    try {
      const sections = new Map((await fetchFortiOsConfig(mock.params)).map((s) => [s.key, s]));
      assert.deepEqual(sections.get('access_rules')!.items[0].srcaddr, ['LAN']);
      assert.equal(JSON.stringify([...sections.values()]).includes('q_origin_key'), false);
      assert.deepEqual(['zones', 'routes', 'admins'].map((k) => sections.get(k)!.status), ['ok', 'error', 'unavailable']);
    } finally {
      mock.close();
    }
  });

  it('compara políticas e aponta a que passou a liberar tudo', () => {
    const p = (extra = {}) => ({ policyid: 7, uuid: 'u7', name: 'Saida', status: 'enable', action: 'accept', srcintf: ['port2'], dstintf: ['port1'], srcaddr: ['LAN'], dstaddr: ['all'], service: ['ALL'], schedule: 'always', ...extra });
    const d = diffSection('access_rules', [p()], [p({ srcaddr: ['all'] })]);
    assert.deepEqual([d.totals.modified, d.items[0].name, d.items[0].opened], [1, 'Saida #7 (port2 → port1)', true]);
    assert.deepEqual(d.items[0].fields, [{ path: 'srcaddr', before: 'LAN', after: 'all' }]);
    assert.equal(diffSection('access_rules', [p()], [p({ srcaddr: ['all'], groups: ['TI'] })]).items[0].opened, undefined);
    assert.equal(diffSection('routes', [{ 'seq-num': 1, gateway: '1.1.1.1' }], [{ 'seq-num': 1, gateway: '1.1.1.2' }]).items[0].name, '#1');
  });

  it('remove senhas dos campos com hífen', () => {
    assert.deepEqual(redactSecrets({ psksecret: 'a', 'auth-pwd': 'b', 'private-key': 'c', 'pre-shared': 'd', name: 'x' }), {
      psksecret: '[removido]', 'auth-pwd': '[removido]', 'private-key': '[removido]', 'pre-shared': '[removido]', name: 'x',
    });
  });
});

describe('SNMP do FortiGate', () => {
  it('lê recursos, interfaces, VPN, SD-WAN, HA e sensores', async () => {
    const S = snmp as any;
    const agent = snmp.createAgent({ port: 16171, address: '127.0.0.1', disableAuthorization: false } as never, () => undefined) as any;
    const mib = agent.getMib();
    const FGT = '1.3.6.1.4.1.12356.101';
    const ro = S.MaxAccess['read-only'];
    const { OctetString: Str, Integer: Int, Counter64: C64, Gauge } = S.ObjectType;
    const c64 = (n: number) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
    const scalar = (name: string, oid: string, v: unknown, type = Gauge) => {
      agent.registerProvider({ name, type: S.MibProviderType.Scalar, oid, scalarType: type, maxAccess: ro });
      mib.setScalarValue(name, v);
    };
    ([[3, 37], [4, 61], [6, 50], [7, 200], [8, 250], [11, 9]] as const).forEach(([n, v]) => scalar(`s${n}`, `${FGT}.4.1.${n}`, v));
    scalar('up', `${FGT}.4.1.20`, c64(720_000), C64);
    scalar('ha', `${FGT}.13.1.1`, 3, Int);
    const table = (name: string, oid: string, cols: Array<[number, number]>, rows: unknown[][]) => {
      agent.registerProvider({
        name, type: S.MibProviderType.Table, oid, maxAccess: S.MaxAccess['not-accessible'],
        tableColumns: [{ number: 999, name: `${name}Idx`, type: Int, maxAccess: ro }, ...cols.map(([number, type]) => ({ number, name: `${name}${number}`, type, maxAccess: ro }))],
        tableIndex: [{ columnName: `${name}Idx` }],
      });
      rows.forEach((r) => mib.addTableRow(name, r));
    };
    table('ifEntry', '1.3.6.1.2.1.2.2.1', [[8, Int]], [[1, 1]]);
    table('ifXEntry', '1.3.6.1.2.1.31.1.1.1', [[1, Str], [6, C64], [10, C64], [15, Gauge]], [[1, 'x1', c64(9_000_000_000), c64(5), 10000]]);
    table('tun', `${FGT}.12.2.2.1`, [[2, Str], [4, Str], [18, C64], [19, C64], [20, Int]], [[1, 'MATRIZ', '1.1.1.1', c64(10), c64(20), 1], [2, 'MATRIZ', '1.1.1.1', c64(1), c64(2), 2]]);
    table('sens', `${FGT}.4.3.2.1`, [[2, Str], [3, Str], [4, Int]], [[1, 'Fan 1', '0', 1]]);
    table('wan', `${FGT}.4.9.2.1`, [[2, Str], [4, Int], [5, Str], [6, Str], [9, Str], [14, Str]], [[1, 'PING', 1, '12.5', '1.0', '100.000', 'port3']]);
    table('hast', `${FGT}.13.2.1.1`, [[2, Str], [11, Str], [12, Int]], [[1, 'FG1', 'fw-a', 1], [2, 'FG2', 'fw-b', 0]]);
    agent.getAuthorizer().addCommunity('teste');
    try {
      const p = { host: '127.0.0.1', port: 16171, version: '2c' as const, community: 'teste' };
      const r = await readFortiGateSnmp(p, true);
      assert.deepEqual([r.cpuPercent, r.memoryPercent, r.activeConnections], [37, 61, 250]);
      assert.deepEqual(r.interfaces, [{ name: 'x1', up: true, speedMbps: 10000, rxBytes: 9_000_000_000, txBytes: 5, wraps: false }]);
      assert.equal(r.extras?.uptimeSeconds, 7200);
      assert.deepEqual(r.extras?.vpns, [{ name: 'MATRIZ', type: 'ipsec', peer: '1.1.1.1', status: 'up', rxBytes: 11, txBytes: 22 }]);
      const { at: _at, ...health } = r.extras!.health;
      assert.deepEqual(health, {
        diskPercent: 25, sessionRate: 9,
        ha: { mode: 'a-p', members: [{ name: 'fw-a', inSync: true }, { name: 'fw-b', inSync: false }] },
        sdwan: [{ check: 'PING', iface: 'port3', alive: false, latencyMs: 12.5, jitterMs: 1, lossPercent: 100 }],
        sensors: [{ name: 'Fan 1', value: '0', alarm: true }],
      });
      assert.equal((await readFortiGateSnmp(p, false)).extras, null);
    } finally {
      agent.close();
    }
  });
});

const URL_PG = process.env.TEST_DATABASE_URL;
describe('sessões do FortiGate no PostgreSQL', { skip: !URL_PG }, () => {
  const SITE = 'it-forti-site';
  it('os resumos contam a sessão uma vez e somam só os bytes novos', async () => {
    const store = new PostgresStore(URL_PG);
    await store.init();
    const pool = new pg.Pool({ connectionString: URL_PG });
    try {
      await pool.query('DELETE FROM sites WHERE id = $1', [SITE]);
      await pool.query(
        `INSERT INTO sites (id, vendor, name, connection_json, appliance_json, telemetry_json, alert_settings_json, created_at, updated_at)
         VALUES ($1, 'fortigate', 'Teste', '{}', '{}', '{}', '{}', now(), now())`,
        [SITE]
      );
      const evs = parseFortiGateSyslog(
        [traffic(`${interim} sentbyte=100 rcvdbyte=0`), traffic(`${interim} sentbyte=200 rcvdbyte=0`), traffic(`${final} sentbyte=300 rcvdbyte=0`)].join('\n'), 'udp'
      );
      await store.insertSyslogs(SITE, 'fortigate', evs, (e) => Date.parse(e.ingestedAt));
      const since = new Date(Date.now() - 3600_000).toISOString();
      const access = await store.aggregateAccess(SITE, since);
      assert.deepEqual([access.totalEvents, access.groups[0].c, access.groups[0].up], [1, 1, 300]);
      for (const t of ['syslog_flow_hourly', 'syslog_radar_hourly']) {
        const r = await pool.query(`SELECT sum(c)::int AS c, sum(bytes)::int AS b FROM ${t} WHERE site_id = $1`, [SITE]);
        assert.deepEqual(r.rows[0], { c: 1, b: 300 }, t);
      }
    } finally {
      await pool.query('DELETE FROM sites WHERE id = $1', [SITE]);
      await pool.end();
      await store.close();
    }
  });
});
