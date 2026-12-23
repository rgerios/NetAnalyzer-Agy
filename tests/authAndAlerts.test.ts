import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { DEFAULT_ALERT_SETTINGS, evaluateOverviewAlerts } from '../server/alertsEngine.ts';
import { AuthManager } from '../server/authManager.ts';
import type { SyslogEvent } from '../server/types.ts';

describe('AuthManager & AlertsEngine', () => {
  it('AuthManager creates user, authenticates async, rotates password, and encrypts secrets', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'fwaudit-auth-'));
    try {
      const auth = new AuthManager(tmpDir);
      await auth.init();
      assert.equal(auth.needsSetup(), true);

      await auth.createInitialUser('admin', 'Str0ngPassw0rd!');
      assert.equal(auth.needsSetup(), false);

      assert.equal(await auth.authenticateUser('admin', 'wrongpass'), null);
      assert.equal(await auth.authenticateUser('admin', 'Str0ngPassw0rd!'), 'admin');

      await auth.changePassword('admin', 'Str0ngPassw0rd!', 'N3wStr0ngPassw0rd!');
      assert.equal(await auth.authenticateUser('admin', 'Str0ngPassw0rd!'), null);
      assert.equal(await auth.authenticateUser('admin', 'N3wStr0ngPassw0rd!'), 'admin');

      const encrypted = auth.encryptSecret('super-secret-token');
      assert.notEqual(encrypted, 'super-secret-token');
      assert.equal(auth.decryptSecret(encrypted), 'super-secret-token');
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('AuthManager: usuário somente-leitura vê só os vendors liberados e nunca vira admin sem querer', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'fwaudit-auth-'));
    try {
      const auth = new AuthManager(tmpDir);
      await auth.init();
      await auth.createInitialUser('admin', 'Str0ngPassw0rd!');

      // Sem vendor nenhum: não cria
      await assert.rejects(() => auth.createUser('analista', 'Str0ngPassw0rd!', 'viewer', []));

      await auth.createUser('analista', 'Str0ngPassw0rd!', 'viewer', ['sonicwall', 'aws']);
      const access = auth.getUserAccess('analista');
      assert.equal(access?.role, 'viewer');
      assert.deepEqual([...access!.vendors].sort(), ['aws', 'sonicwall']);

      // Admin sempre reportado com acesso a tudo, independente do que foi passado
      await auth.createUser('outroadmin', 'Str0ngPassw0rd!', 'admin', ['sonicwall']);
      assert.deepEqual([...auth.getUserAccess('outroadmin')!.vendors].sort(), ['aws', 'fortigate', 'sonicwall']);

      await auth.updateUserAccess('analista', 'viewer', ['fortigate']);
      assert.deepEqual(auth.getUserAccess('analista')!.vendors, ['fortigate']);

      const users = auth.listUsers();
      assert.equal(users.length, 3);

      await auth.deleteUser('analista');
      assert.equal(auth.getUserAccess('analista'), null);

      // Nunca deixa o banco sem nenhum admin
      await auth.deleteUser('outroadmin');
      await assert.rejects(() => auth.updateUserAccess('admin', 'viewer', ['sonicwall']));
      await assert.rejects(() => auth.deleteUser('admin'));
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('evaluateOverviewAlerts detects port scan from a single source IP', () => {
    const now = new Date().toISOString();
    const syslogs: SyslogEvent[] = Array.from({ length: 12 }, (_, idx) => ({
      id: `ev-${idx}`,
      timestamp: now.slice(0, 19).replace('T', ' '),
      firewallHost: '192.168.1.1',
      serialNumber: 'SN1',
      priority: 4,
      severity: 'warning',
      categoryCode: '1024',
      categoryName: 'Security',
      messageId: '537',
      action: 'drop',
      srcIp: '198.51.100.77',
      srcPort: 50000 + idx,
      srcZone: 'WAN',
      dstIp: '10.0.0.5',
      dstPort: 1000 + idx,
      dstZone: 'DMZ',
      natSrcIp: null,
      natSrcPort: null,
      natDstIp: null,
      natDstPort: null,
      protocol: 'tcp',
      ruleRef: null,
      natRuleRef: null,
      bytesSent: 0,
      bytesRcvd: 0,
      appName: null,
      user: null,
      message: 'Port scan drop',
      raw: '',
      source: 'udp',
      ingestedAt: now,
    }));

    const alerts = evaluateOverviewAlerts(
      { interfaces: [], vpns: [], licenses: [] },
      syslogs,
      { ...DEFAULT_ALERT_SETTINGS, portScanUniquePortsThreshold: 10 },
      'sonicwall',
      { nowMs: Date.parse(now) }
    );

    assert.ok(alerts.some((a) => a.category === 'anomaly' && a.sourceIp === '198.51.100.77'));
  });

  it('não trata arquivo limpo, bloqueio por país ou sonda de SSO como incidente; malware real continua crítico', () => {
    const now = new Date().toISOString();
    const ev = (id: string, patch: Partial<SyslogEvent>) =>
      ({
        id, timestamp: now, ingestedAt: now, firewallHost: 'fw', serialNumber: 'S', priority: 1, severity: 'alert',
        categoryCode: '0', categoryName: 'Sistema', messageId: '1', action: 'drop', srcIp: '198.51.100.1', srcPort: 1,
        srcZone: 'WAN', dstIp: '10.0.0.5', dstPort: 443, dstZone: 'LAN', protocol: 'tcp', bytesSent: 0, bytesRcvd: 0,
        message: '', raw: '', ...patch,
      }) as SyslogEvent;
    const run = (events: SyslogEvent[]) =>
      evaluateOverviewAlerts({ interfaces: [], vpns: [], licenses: [] }, events, DEFAULT_ALERT_SETTINGS, 'sonicwall', { nowMs: Date.parse(now) });

    const noise = run([
      ev('a', { priority: 5, action: 'allow', message: 'Gateway Anti-Virus Status: GOOD. File forwarding to Sandbox truncated. http://x/y' }),
      ev('b', { message: 'Initiator from country blocked: Initiator IP:198.51.100.1 Country Name:China' }),
      ev('c', { categoryCode: '2048', message: 'TCP connection from LAN denied' }),
      ev('d', { categoryCode: '64', message: 'TCP packet dropped' }),
      ...Array.from({ length: 30 }, (_, i) => ev(`s${i}`, { priority: 4, action: 'deny', message: 'User login denied - SSO probe failed' })),
    ]);
    assert.deepEqual(noise.filter((a) => ['malware', 'critical-log', 'auth'].includes(a.category)), []);

    const real = run([
      ev('m1', { categoryCode: '2048', message: 'Gateway Anti-Virus Alert: Eicar.A (Trojan) blocked' }),
      ev('m2', { categoryCode: '2048', message: 'Gateway Anti-Virus Alert: Eicar.A (Trojan) blocked' }),
      ev('h', { action: 'system', messageId: '2', message: 'HA failover: primary is down' }),
      ...Array.from({ length: 6 }, (_, i) => ev(`l${i}`, { priority: 4, action: 'deny', message: 'User login denied due to bad credentials' })),
    ]);
    const malware = real.filter((a) => a.category === 'malware');
    assert.equal(malware.length, 1);
    assert.equal(malware[0].eventCount, 2);
    assert.ok(real.some((a) => a.category === 'critical-log'));
    assert.ok(real.some((a) => a.category === 'auth'));
  });

  it('ataque externo bloqueado vira um aviso; interno, não bloqueado ou malware confirmado seguem críticos', () => {
    const now = new Date().toISOString();
    const ev = (id: string, patch: Partial<SyslogEvent>) =>
      ({
        id, timestamp: now, ingestedAt: now, firewallHost: 'fw', serialNumber: 'S', priority: 4, severity: 'warning',
        categoryCode: '0', categoryName: 'Sistema', messageId: '1', action: 'drop', srcIp: '8.8.4.4', srcPort: 1,
        srcZone: 'WAN', dstIp: '10.0.0.5', dstPort: 443, dstZone: 'LAN', protocol: 'tcp', bytesSent: 0, bytesRcvd: 0,
        message: '', raw: '', ...patch,
      }) as SyslogEvent;
    const alerts = evaluateOverviewAlerts(
      { interfaces: [], vpns: [], licenses: [] },
      [
        ev('w1', { categoryCode: '512', action: 'deny', srcIp: '13.215.174.247', message: 'WAF BLOCK · regra GeoIPBlockOthers' }),
        ev('w2', { action: 'system', srcIp: '165.154.163.10', message: 'Suspected Botnet initiator blocked: Initiator IP:165.154.163.10' }),
        ev('i', { srcIp: '172.16.200.76', message: 'Suspected Botnet responder blocked: Responder IP:47.237.25.208' }),
        ...Array.from({ length: 300 }, (_, i) => ev(`web${i}`, { srcIp: '192.168.0.50', dstPort: 1 + i, message: 'Web site access denied' })),
        ev('p', { action: 'allow', srcIp: '45.1.1.1', message: 'IPS Detection Alert: exploit attempt' }),
        ev('a1', { action: 'system', srcIp: '69.171.211.202', message: 'Gateway Anti-Virus Status: PENDING. File forwarding to Sandbox truncated. http://x.com/malware/exploit' }),
        ev('a2', { action: 'system', srcIp: '69.171.211.203', message: 'Gateway Anti-Virus Status: File sent to Sandbox, awaiting receipt confirmation. http://x.com/a' }),
        ev('z', { categoryCode: '2048', srcIp: '199.232.210.172', message: 'Gateway Anti-Virus Alert: Multi-compressed ZIP/GZIP file blocked' }),
        ...Array.from({ length: 30 }, (_, i) => ev(`pl${i}`, { action: 'deny', message: 'User login denied - not allowed by Policy rule' })),
        ev('a3', { srcIp: '69.171.211.204', message: 'Gateway Anti-Virus Status: BAD. Sandbox verdict received for http://x.com/a' }),
        ...Array.from({ length: 250 }, (_, i) => ev(`e${i}`, { srcIp: '9.9.9.9', message: 'Connection denied' })),
        ...Array.from({ length: 250 }, (_, i) => ev(`n${i}`, { srcIp: '192.168.0.222', message: 'Connection denied' })),
      ],
      DEFAULT_ALERT_SETTINGS,
      'sonicwall',
      { nowMs: Date.parse(now) }
    );
    const sev = Object.fromEntries(alerts.map((a) => [a.id, a.severity]));
    assert.equal(sev['ips-contained'], 'warning');
    assert.match(alerts.find((a) => a.id === 'ips-contained')!.title, /2 origens externas/);
    assert.equal(sev['botnet-internal'], 'critical');
    assert.equal(sev['ips-45.1.1.1'], 'critical');
    assert.equal(sev['susp-9.9.9.9'], 'warning');
    assert.equal(sev['susp-192.168.0.222'], 'critical');
    assert.ok(!alerts.some((a) => a.sourceIp === '192.168.0.50'), 'filtro de sites não é varredura');
    assert.equal(sev['av-format-blocked'], 'warning');
    assert.equal(sev['auth-login-failures'], undefined);
    assert.deepEqual(alerts.filter((a) => a.category === 'malware' && a.severity === 'critical').map((a) => a.sourceIp), ['69.171.211.204']);
  });
});
