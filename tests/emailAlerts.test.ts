import assert from 'node:assert/strict';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import { buildAlertEmail, DEFAULT_EMAIL_SETTINGS, durationLabel, EmailSendError, mergeEmailSettings, sendEmail, toPublicEmailConfig, topicOf, type EmailMessage } from '../server/email.ts';
import { createEmailAlerts, type EmailState } from '../server/emailAlerts.ts';
import type { AlertRecord, EmailSettings } from '../server/types.ts';

const MIN = 60_000;
const T0 = Date.parse('2026-12-30T12:00:00Z');
const SITE = { id: 's1', name: 'Matriz' };
const settings = (over: Partial<EmailSettings> = {}): EmailSettings => ({ ...DEFAULT_EMAIL_SETTINGS, enabled: true, host: 'smtp.exemplo.com', from: 'a@exemplo.com', to: ['b@exemplo.com'], ...over });
const alert = (id: string, category: AlertRecord['category'], severity: AlertRecord['severity'] = 'critical') =>
  ({ id, category, severity, title: `T ${id}`, description: 'd', metricValue: 'DOWN', firstSeenAt: new Date(T0).toISOString() }) as AlertRecord;
const vpn = alert('vpn-down-A', 'vpn', 'warning');

function setup(initial: Partial<EmailState> | null = null) {
  const sent: EmailMessage[] = [];
  let fail: Error | null = null;
  let saved: EmailState | null = null;
  const alerts = createEmailAlerts({
    vendor: 'fortigate',
    load: async () => initial,
    save: async (s) => { saved = structuredClone(s); },
    send: async (_s, m) => { if (fail) throw fail; sent.push(m); return []; },
  });
  const step = async (min: number, active: AlertRecord[], s = settings()) => {
    alerts.observe(SITE, active, s, T0 + min * MIN);
    await alerts.flush(s, [SITE.id], T0 + min * MIN);
  };
  return { alerts, sent, step, failWith: (e: Error | null) => { fail = e; }, saved: () => saved! };
}

describe('alertas por e-mail', () => {
  it('avisa a queda depois de confirmar e a volta com a duração', async () => {
    const t = setup();
    await t.step(0, [vpn]);
    assert.equal(t.sent.length, 0);
    await t.step(1, [vpn]);
    await t.step(5, [vpn]);
    assert.deepEqual(t.sent.map((m) => m.subject), ['[NetAnalyzer] Alerta: T vpn-down-A - Matriz']);
    await t.step(12, []);
    assert.equal(t.sent.length, 1);
    await t.step(13, []);
    assert.equal(t.sent[1].subject, '[NetAnalyzer] Voltou ao normal: T vpn-down-A - Matriz (durou 12 min)');
    assert.deepEqual(t.saved().incidents, {});
  });

  it('ignora queda rápida e não repete aviso quando oscila', async () => {
    const t = setup();
    await t.step(0, [vpn]);
    await t.step(0.5, []);
    await t.step(3, []);
    assert.equal(t.sent.length, 0);
    await t.step(10, [vpn]);
    await t.step(11, [vpn]);
    await t.step(12, []);
    await t.step(12.5, [vpn]);
    await t.step(20, [vpn]);
    assert.equal(t.sent.length, 1);
  });

  it('envia só os tipos escolhidos e junta os da mesma localidade', async () => {
    const t = setup();
    const s = settings({ delayMinutes: 0 });
    await t.step(0, [vpn, alert('link-down-X1', 'link-down'), alert('link-down-X5', 'link-down', 'warning'), alert('ips', 'ips')], s);
    assert.deepEqual(t.sent.map((m) => m.subject), ['[NetAnalyzer] 2 alertas - Matriz']);
    assert.deepEqual([topicOf(alert('a', 'link-down', 'warning')), topicOf(alert('b', 'bandwidth')), topicOf(alert('c', 'auth'))], ['port', 'resource', 'security']);
  });

  it('segurança avisa na hora, sem e-mail de volta nem repetição na mesma hora', async () => {
    const t = setup();
    const s = settings({ topics: ['security'] });
    const scan = alert('anomaly-scan-1', 'anomaly');
    await t.step(0, [scan], s);
    await t.step(5, [], s);
    await t.step(30, [scan], s);
    await t.step(31, [], s);
    assert.equal(t.sent.length, 1);
    await t.step(92, [], s);
    await t.step(93, [scan], s);
    assert.equal(t.sent.length, 2);
  });

  it('guarda o que falhou, reenvia sozinho e sobrevive a reinício', async () => {
    const t = setup();
    const s = settings({ delayMinutes: 0 });
    t.failWith(new EmailSendError('sem conexão'));
    await t.step(0, [vpn], s);
    await t.step(0.5, [], s);
    assert.equal(t.alerts.status().queued, 2);
    assert.equal(t.alerts.status().lastError, 'sem conexão');

    const again = setup(t.saved());
    await again.alerts.init();
    await again.step(0.8, [], s);
    assert.equal(again.sent.length, 0, 'respeita a espera entre tentativas');
    await again.step(20, [], s);
    assert.deepEqual(again.sent.map((m) => m.subject.includes('Voltou')), [false, true]);
    assert.match(again.sent[0].text, /saiu com atraso/);
    assert.deepEqual([again.alerts.status().queued, again.alerts.status().lastError], [0, null]);
  });

  it('senha recusada espera 30 min; mensagem recusada não trava a fila; 48 h descarta', async () => {
    const s = settings({ delayMinutes: 0 });
    const a = setup();
    a.failWith(new EmailSendError('senha', { auth: true }));
    await a.step(0, [vpn], s);
    a.failWith(null);
    await a.step(29, [vpn], s);
    assert.equal(a.sent.length, 0);
    await a.step(30, [vpn], s);
    assert.equal(a.sent.length, 1);

    const b = setup();
    b.failWith(new EmailSendError('recusada', { permanent: true }));
    for (let m = 0; m <= 150; m += 30) await b.step(m, [vpn], s);
    assert.equal(b.alerts.status().queued, 0);

    const c = setup();
    c.failWith(new EmailSendError('fora'));
    await c.step(0, [vpn], s);
    await c.step(49 * 60, [vpn], s);
    assert.equal(c.alerts.status().queued, 0);
  });

  it('desligar limpa a fila e localidade removida não gera aviso', async () => {
    const t = setup();
    t.failWith(new EmailSendError('fora'));
    await t.step(0, [vpn], settings({ delayMinutes: 0 }));
    await t.step(1, [vpn], settings({ enabled: false }));
    assert.equal(t.alerts.status().queued, 0);
    t.failWith(null);
    t.alerts.observe(SITE, [vpn], settings(), T0);
    await t.alerts.flush(settings(), ['outra'], T0);
    assert.deepEqual(t.saved().incidents, {});
  });

  it('escapa HTML e formata a duração', () => {
    const m = buildAlertEmail('opened', 'sonicwall', 'Filial\r\nBcc: x', [{ alert: { ...vpn, title: '<b>x</b>' }, startedMs: T0 }]);
    assert.equal(m.html.includes('<b>x'), false);
    assert.equal(/[\r\n]/.test(m.subject), false);
    assert.deepEqual([20_000, 5 * MIN, 125 * MIN, 1500 * MIN].map(durationLabel), ['menos de 1 min', '5 min', '2 h 5 min', '1 d 1 h']);
  });
});

describe('configuração do e-mail', () => {
  const enc = (v: string) => `enc:${v}`;
  const full = { host: 'smtp.exemplo.com', from: 'a@exemplo.com', to: 'b@exemplo.com; c@exemplo.com', username: 'u', password: 'p', enabled: true };

  it('não leva a senha salva para outro servidor', async () => {
    const saved = await mergeEmailSettings(DEFAULT_EMAIL_SETTINGS, full, enc);
    assert.deepEqual([saved.passwordEncrypted, saved.to], ['enc:p', ['b@exemplo.com', 'c@exemplo.com']]);
    assert.equal((await mergeEmailSettings(saved, { password: '', port: 465 }, enc)).passwordEncrypted, 'enc:p');
    await assert.rejects(mergeEmailSettings(saved, { host: 'smtp.outro.com' }, enc), /Informe a senha/);
  });

  it('recusa o que não serve', async () => {
    const bad = (over: object, re: RegExp) => assert.rejects(mergeEmailSettings(DEFAULT_EMAIL_SETTINGS, { ...full, ...over }, enc), re);
    await bad({ to: 'x' }, /Destinatário/);
    await bad({ to: '' }, /Preencha/);
    await bad({ from: 'NOC <a@b.com>' }, /Remetente/);
    await bad({ security: 'none' }, /criptografia/);
    await bad({ host: '169.254.169.254' }, /bloqueado/);
    await bad({ host: 'db', port: 5432 }, /bloqueado/);
    await bad({ topics: [] }, /ao menos um tipo/);
  });

  it('nunca mostra a senha, e esconde endereços de quem só lê', async () => {
    const s = await mergeEmailSettings(DEFAULT_EMAIL_SETTINGS, full, enc);
    const st = { queued: 0, lastSentAt: null, lastError: null };
    assert.equal(JSON.stringify(toPublicEmailConfig(s, st, true)).includes('enc:p'), false);
    const viewer = toPublicEmailConfig(s, st, false);
    assert.deepEqual([viewer.host, viewer.username, viewer.from, viewer.to], ['', '', '', []]);
  });
});

describe('envio SMTP', () => {
  let server: net.Server;
  let port = 0;
  const got: string[] = [];
  const old = process.env.ALLOW_LOCAL_WEBHOOKS;
  before(async () => {
    process.env.ALLOW_LOCAL_WEBHOOKS = 'true';
    server = net.createServer((sock) => {
      let data = false;
      let buf = '';
      sock.on('error', () => undefined);
      sock.write('220 teste\r\n');
      sock.on('data', (chunk) => {
        buf += chunk;
        if (data) {
          if (!buf.includes('\r\n.\r\n')) return;
          got.push(buf);
          buf = '';
          data = false;
          sock.write('250 ok\r\n');
          return;
        }
        for (let i = buf.indexOf('\r\n'); i >= 0; i = buf.indexOf('\r\n')) {
          const line = buf.slice(0, i);
          buf = buf.slice(i + 2);
          if (line === 'DATA') { data = true; sock.write('354 go\r\n'); }
          else if (/^RCPT.*recusado/.test(line)) sock.write('550 desconhecido\r\n');
          else if (line === 'STARTTLS') sock.write('502 sem suporte\r\n');
          else if (line === 'QUIT') sock.end('221 tchau\r\n');
          else sock.write('250 ok\r\n');
        }
      });
    });
    await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
    port = (server.address() as AddressInfo).port;
  });
  after(() => {
    if (old === undefined) delete process.env.ALLOW_LOCAL_WEBHOOKS;
    else process.env.ALLOW_LOCAL_WEBHOOKS = old;
    server.close();
  });
  const msg = { id: 'abc', subject: 'Queda', text: 'corpo', html: '<p>corpo</p>' };
  const local = (over: Partial<EmailSettings> = {}) => settings({ host: '127.0.0.1', port, security: 'none', ...over });

  it('entrega e informa destinatário recusado', async () => {
    const rejected = await sendEmail(local({ to: ['b@exemplo.com', 'recusado@exemplo.com'] }), '', msg);
    assert.deepEqual(rejected, ['recusado@exemplo.com']);
    assert.match(got[0], /Subject: Queda/);
    assert.match(got[0], /Message-ID: <abc@exemplo.com>/i);
  });

  it('não envia sem criptografia quando ela foi pedida, e marca recusa definitiva', async () => {
    await assert.rejects(sendEmail(local({ security: 'starttls' }), '', msg), (e: EmailSendError) => /criptografia/i.test(e.message) && !e.permanent);
    await assert.rejects(sendEmail(local({ to: ['recusado@exemplo.com'] }), '', msg), (e: EmailSendError) => e.permanent);
    assert.equal(got.length, 1);
  });

  it('explica falta de conexão', async () => {
    await assert.rejects(sendEmail(local({ port: 1 }), '', msg), /Sem conexão/);
  });
});
