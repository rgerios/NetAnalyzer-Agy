import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MAX_RANGE, buildTasks, isValidHostname, parseHosts, parsePorts } from '../shared/troubleshooting.ts';
import { resolveSafeTestTarget } from '../server/securityGuards.ts';
import { parseRdap, pingHost, testTcp } from '../server/troubleshooting.ts';

describe('troubleshooting: analisadores', () => {
  it('parsePorts aceita listas, faixas e descarta inválidos', () => {
    assert.deepEqual(parsePorts('80, 443; 22'), [22, 80, 443]);
    assert.deepEqual(parsePorts('8080-8082'), [8080, 8081, 8082]);
    assert.deepEqual(parsePorts('0, 70000, abc, 80x'), []);
    assert.equal(parsePorts(`1-${MAX_RANGE * 10}`).length, MAX_RANGE + 1);
  });

  it('parseHosts separa por linha/vírgula, aceita host:porta e ignora comentários e esquema', () => {
    assert.deepEqual(parseHosts('a.com, https://b.com/x\n# nada\n10.0.0.5:8080\n'), [
      { host: 'a.com', port: null },
      { host: 'b.com', port: null },
      { host: '10.0.0.5', port: 8080 },
    ]);
  });

  it('buildTasks usa 80 e 443 quando não há portas e respeita a porta do host', () => {
    assert.deepEqual(buildTasks('a.com\nb.com:22', ''), [
      { host: 'a.com', port: 80 },
      { host: 'a.com', port: 443 },
      { host: 'b.com', port: 22 },
    ]);
  });

  it('isValidHostname rejeita caminhos, espaços e caracteres de shell', () => {
    assert.equal(isValidHostname('exemplo.com.br'), true);
    assert.equal(isValidHostname('10.0.0.1'), true);
    assert.equal(isValidHostname('2606:4700::1111'), true);
    for (const bad of ['a b', 'a.com;rm', '$(id)', 'a.com/x', '', '-x']) assert.equal(isValidHostname(bad), false, bad);
  });
});

describe('troubleshooting: proteção contra uso indevido', () => {
  it('bloqueia loopback, metadata, serviços internos e localhost', async () => {
    for (const host of ['127.0.0.1', '169.254.169.254', 'db', 'portainer', 'localhost', '0.0.0.0', '::1', 'metadata.google.internal']) {
      await assert.rejects(resolveSafeTestTarget(host, 80), `${host} deveria ser bloqueado`);
    }
  });

  it('permite IPs privados (o objetivo é diagnosticar a LAN)', async () => {
    assert.equal(await resolveSafeTestTarget('192.168.1.10', 443), '192.168.1.10');
    assert.equal(await resolveSafeTestTarget('10.1.2.3', 22), '10.1.2.3');
  });

  it('testTcp e pingHost devolvem BLOCKED/erro sem tentar conectar em destinos proibidos', async () => {
    const tcp = await testTcp('127.0.0.1', 5432, 500, false);
    assert.equal(tcp.status, 'BLOCKED');
    assert.equal(tcp.open, false);
    const ping = await pingHost('169.254.169.254', 500);
    assert.equal(ping.success, false);
    assert.match(String(ping.error), /bloqueado|metadata/i);
  });
});

describe('troubleshooting: RDAP', () => {
  it('extrai rede, faixa, CIDR, datas, titular e contato de abuso', () => {
    const r = parseRdap(
      {
        handle: 'NET-8-8-8-0-2',
        name: 'GOGL',
        type: 'DIRECT ALLOCATION',
        startAddress: '8.8.8.0',
        endAddress: '8.8.8.255',
        country: 'US',
        status: ['active'],
        cidr0_cidrs: [{ v4prefix: '8.8.8.0', length: 24 }],
        events: [
          { eventAction: 'registration', eventDate: '2023-12-28T17:24:56Z' },
          { eventAction: 'last changed', eventDate: '2023-12-28T17:24:56Z' },
        ],
        remarks: [{ description: ['Teste'] }],
        entities: [
          {
            roles: ['registrant'],
            vcardArray: ['vcard', [['fn', {}, 'text', 'Google LLC']]],
            entities: [{ roles: ['abuse'], vcardArray: ['vcard', [['fn', {}, 'text', 'Abuse'], ['email', {}, 'text', 'network-abuse@google.com']]] }],
          },
        ],
      },
      'rdap.arin.net'
    );
    assert.equal(r.name, 'GOGL');
    assert.equal(r.range, '8.8.8.0 – 8.8.8.255');
    assert.deepEqual(r.cidr, ['8.8.8.0/24']);
    assert.equal(r.organization, 'Google LLC');
    assert.equal(r.registeredAt, '2023-12-28T17:24:56Z');
    assert.deepEqual(r.contacts.find((c) => c.role === 'abuse'), { role: 'abuse', name: 'Abuse', email: 'network-abuse@google.com' });
    assert.deepEqual(r.remarks, ['Teste']);
  });

  it('não quebra com resposta vazia', () => {
    const r = parseRdap({}, 'x');
    assert.equal(r.name, null);
    assert.deepEqual(r.contacts, []);
    assert.deepEqual(r.cidr, []);
  });
});
