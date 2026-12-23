import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { AlertEventBuffer } from '../server/alertBuffer.ts';
import { DEFAULT_ALERT_SETTINGS, evaluateOverviewAlerts } from '../server/alertsEngine.ts';
import type { SyslogEvent } from '../server/types.ts';

const NOW = Date.parse('2026-12-23T17:30:00Z');
const ev = (id: string, ageMin: number, patch: Partial<SyslogEvent> = {}) => {
  const at = new Date(NOW - ageMin * 60_000).toISOString();
  return {
    id, timestamp: at, ingestedAt: at, priority: 4, severity: 'warning', categoryCode: '0', categoryName: 'x', messageId: '1',
    action: 'drop', srcIp: '192.168.0.9', srcPort: 1, srcZone: 'LAN', dstIp: '47.1.1.1', dstPort: 443, dstZone: 'WAN',
    protocol: 'tcp', bytesSent: 0, bytesRcvd: 0, message: 'Connection denied', raw: 'cru', ...patch,
  } as SyslogEvent;
};
const botnet = (id: string, ageMin: number, srcIp: string) => ev(id, ageMin, { srcIp, message: 'Suspected Botnet responder blocked: Responder IP:47.1.1.1' });
const evaluate = (buffer: AlertEventBuffer, memory: SyslogEvent[]) => {
  const w = buffer.read(NOW, 60);
  return evaluateOverviewAlerts({ interfaces: [], vpns: [], licenses: [] }, memory, DEFAULT_ALERT_SETTINGS, 'sonicwall', {
    nowMs: NOW, focusEvents: w.events, focusSinceMs: w.sinceMs, botnetContacts: w.contacts,
  });
};

describe('janela de alertas', () => {
  it('guarda os 60 min mesmo quando a memória geral cobre menos, e botnet por 24 h num alerta só', () => {
    const b = new AlertEventBuffer();
    b.add([botnet('velho', 25 * 60, '10.0.0.1'), botnet('b1', 20 * 60, '10.0.0.2'), ev('fora', 61), ...Array.from({ length: 60 }, (_, i) => ev(`d${i}`, 50)), botnet('b2', 20, '10.0.0.3')]);
    const alerts = evaluate(b, [ev('ok', 1, { action: 'allow' })]);
    const susp = alerts.find((a) => a.id === 'susp-192.168.0.9');
    assert.equal(susp?.eventCount, 60);
    assert.match(susp!.description, /60 min/);
    const bot = alerts.filter((a) => /botnet/i.test(a.title));
    assert.equal(bot.length, 1);
    assert.match(bot[0].title, /^2 máquinas internas/);
    assert.match(bot[0].description, /todas bloqueadas/);
  });

  it('ignora o que não gera alerta, descarta o log cru e não duplica ao completar com o banco', () => {
    const b = new AlertEventBuffer();
    b.add([ev('novo', 1), ev('livre', 1, { action: 'allow' }), ev('site', 1, { message: 'Web site access denied' })]);
    b.seed([ev('novo', 1), ev('antigo', 30), botnet('bot', 300, '10.0.0.2')]);
    const w = b.read(NOW, 60);
    assert.deepEqual(w.events.map((e) => e.id), ['novo', 'antigo']);
    assert.equal(w.events[0].raw, '');
    assert.deepEqual(w.contacts.map((e) => e.id), ['bot']);
  });

  it('se passar do limite, informa o período realmente coberto', () => {
    const b = new AlertEventBuffer(50);
    b.add([ev('a', 55), ...Array.from({ length: 50 }, (_, i) => ev(`r${i}`, 10))]);
    const susp = evaluate(b, []).find((a) => a.id === 'susp-192.168.0.9');
    assert.match(susp!.description, /10 min/);
  });
});
