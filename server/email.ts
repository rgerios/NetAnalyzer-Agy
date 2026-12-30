import nodemailer from 'nodemailer';
import { EMAIL_TOPICS, type EmailPublicConfig, type EmailQueueStatus, type EmailTopic } from '../shared/types.ts';
import { assertSafeOutboundUrl, UnsafeOutboundUrlError } from './securityGuards.ts';
import type { AlertRecord, EmailSettings, FirewallVendor, OverviewAlert } from './types.ts';

export const MAX_RECIPIENTS = 20;
const DEFAULT_TOPICS: EmailTopic[] = ['link', 'vpn', 'collector'];

export const DEFAULT_EMAIL_SETTINGS: EmailSettings = {
  enabled: false,
  host: '',
  port: 587,
  security: 'starttls',
  username: '',
  passwordEncrypted: '',
  from: '',
  to: [],
  ignoreTlsErrors: false,
  topics: DEFAULT_TOPICS,
  delayMinutes: 1,
};

const isAddress = (v: string) => v.length <= 254 && /^[^\s@<>(),;:"\\[\]]+@[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i.test(v);
const text = (v: unknown) => (typeof v === 'string' ? v.trim() : '');
const topicsOf = (v: unknown): EmailTopic[] => (Array.isArray(v) ? EMAIL_TOPICS.filter((t) => v.includes(t)) : DEFAULT_TOPICS);

export function normalizeEmailSettings(raw?: Partial<EmailSettings> | null): EmailSettings {
  const d = DEFAULT_EMAIL_SETTINGS;
  if (!raw) return { ...d };
  const port = Number(raw.port);
  const delay = Number(raw.delayMinutes);
  return {
    enabled: raw.enabled === true,
    host: text(raw.host),
    port: Number.isInteger(port) && port > 0 && port < 65536 ? port : d.port,
    security: raw.security === 'ssl' || raw.security === 'none' ? raw.security : 'starttls',
    username: text(raw.username),
    passwordEncrypted: typeof raw.passwordEncrypted === 'string' ? raw.passwordEncrypted : '',
    from: text(raw.from),
    to: Array.isArray(raw.to) ? raw.to.map(text).filter(isAddress).slice(0, MAX_RECIPIENTS) : [],
    ignoreTlsErrors: raw.ignoreTlsErrors === true,
    topics: topicsOf(raw.topics),
    delayMinutes: Number.isFinite(delay) ? Math.min(30, Math.max(0, Math.round(delay))) : d.delayMinutes,
  };
}

export const isEmailConfigured = (s: EmailSettings) => Boolean(s.host && s.from && s.to.length > 0);

/** Aplica o que veio da tela. Lança Error com texto para o usuário quando algo não serve. */
export async function mergeEmailSettings(
  prev: EmailSettings,
  body: Record<string, unknown>,
  encrypt: (plain: string) => string
): Promise<EmailSettings> {
  const next: EmailSettings = { ...prev };
  if (typeof body.enabled === 'boolean') next.enabled = body.enabled;
  if (body.host !== undefined) next.host = text(body.host).toLowerCase();
  if (body.port !== undefined) {
    next.port = Number(body.port);
    if (!Number.isInteger(next.port) || next.port < 1 || next.port > 65535) throw new Error('Porta do servidor de e-mail inválida.');
  }
  if (body.security === 'starttls' || body.security === 'ssl' || body.security === 'none') next.security = body.security;
  if (typeof body.ignoreTlsErrors === 'boolean') next.ignoreTlsErrors = body.ignoreTlsErrors;
  if (body.username !== undefined) next.username = text(body.username);
  if (body.from !== undefined) next.from = text(body.from);
  if (body.to !== undefined) {
    const list = [...new Set((Array.isArray(body.to) ? body.to.map(String) : String(body.to).split(/[\s,;]+/)).map((v) => v.trim()).filter(Boolean))];
    const bad = list.find((v) => !isAddress(v));
    if (bad) throw new Error(`Destinatário inválido: ${bad.slice(0, 80)}`);
    if (list.length > MAX_RECIPIENTS) throw new Error(`Use no máximo ${MAX_RECIPIENTS} destinatários.`);
    next.to = list;
  }
  if (body.topics !== undefined) next.topics = topicsOf(body.topics);
  if (body.delayMinutes !== undefined) next.delayMinutes = normalizeEmailSettings({ delayMinutes: Number(body.delayMinutes) }).delayMinutes;

  // A senha salva só vale para o servidor e o usuário para os quais foi digitada
  if (next.host !== prev.host || next.username !== prev.username) next.passwordEncrypted = '';
  if (typeof body.password === 'string' && body.password) next.passwordEncrypted = encrypt(body.password);

  if (next.from && !isAddress(next.from)) throw new Error('Remetente inválido. Use só o endereço, como alertas@empresa.com.br.');
  if (next.host) {
    if (!/^[a-z0-9.:-]+$/.test(next.host)) throw new Error('Servidor de e-mail inválido. Use só o nome ou o IP, sem http://.');
    await checkHost(next, false);
  }
  if (next.username && !next.passwordEncrypted) throw new Error('Informe a senha do e-mail para este servidor e usuário.');
  if (next.security === 'none' && next.username) throw new Error('Sem criptografia, a senha iria aberta pela rede. Use STARTTLS ou SSL/TLS, ou deixe o usuário vazio.');
  if (next.enabled && !isEmailConfigured(next)) throw new Error('Preencha servidor, remetente e ao menos um destinatário antes de ligar o e-mail.');
  if (next.enabled && next.topics.length === 0) throw new Error('Escolha ao menos um tipo de alerta para enviar por e-mail.');
  return next;
}

async function checkHost(s: EmailSettings, resolveDns: boolean): Promise<void> {
  const host = s.host.includes(':') ? `[${s.host}]` : s.host;
  await assertSafeOutboundUrl(`http://${host}:${s.port}`, {
    allowLoopback: process.env.ALLOW_LOCAL_WEBHOOKS === 'true',
    resolveDns,
    label: 'servidor de e-mail',
  });
}

/** Quem não é administrador vê só se está ligado: endereços e servidor ficam de fora. */
export function toPublicEmailConfig(s: EmailSettings, status: EmailQueueStatus, full: boolean): EmailPublicConfig {
  const { passwordEncrypted, ...rest } = s;
  const pub = { ...rest, hasPassword: Boolean(passwordEncrypted), configured: isEmailConfigured(s), status };
  return full ? pub : { ...pub, host: '', username: '', from: '', to: [], status: { ...status, lastError: null } };
}

export function topicOf(alert: OverviewAlert): EmailTopic {
  switch (alert.category) {
    case 'link-down':
      return alert.severity === 'critical' ? 'link' : 'port';
    case 'vpn':
    case 'collector':
    case 'license':
      return alert.category;
    case 'resource':
    case 'bandwidth':
      return 'resource';
    case 'config-change':
      return 'config';
    default:
      return 'security';
  }
}

export interface EmailMessage {
  id: string;
  subject: string;
  text: string;
  html: string;
}

/** Falha de envio com texto para o usuário; `permanent` = o servidor recusou esta mensagem. */
export class EmailSendError extends Error {
  readonly permanent: boolean;
  readonly auth: boolean;
  constructor(message: string, kind: { permanent?: boolean; auth?: boolean } = {}) {
    super(message);
    this.name = 'EmailSendError';
    this.permanent = kind.permanent === true;
    this.auth = kind.auth === true;
  }
}

function explain(err: unknown): EmailSendError {
  if (err instanceof UnsafeOutboundUrlError) return new EmailSendError(err.message);
  const e = err as { code?: string; responseCode?: number; response?: string; message?: string };
  const detail = (e.response || e.message || 'erro desconhecido').replace(/\s+/g, ' ').slice(0, 200);
  if (e.code === 'EAUTH' || e.code === 'ENOAUTH') return new EmailSendError(`O servidor de e-mail recusou o usuário ou a senha (${detail}).`, { auth: true });
  if (/certificate|self.signed|altnames/i.test(detail)) return new EmailSendError(`O certificado do servidor de e-mail não foi aceito (${detail}).`);
  if (e.code === 'ETLS' || /wrong version number|STARTTLS|TLS handshake/i.test(detail)) return new EmailSendError(`Falha na criptografia. Confira a porta e a segurança escolhidas (${detail}).`);
  if (e.responseCode) {
    return new EmailSendError(`O servidor de e-mail recusou a mensagem (${detail}).`, { permanent: e.responseCode >= 500 && ['EENVELOPE', 'EMESSAGE'].includes(e.code ?? '') });
  }
  return new EmailSendError(`Sem conexão com o servidor de e-mail (${detail}).`);
}

/** Envia agora. Devolve os destinatários que o servidor recusou quando outros foram aceitos. */
export async function sendEmail(s: EmailSettings, password: string, msg: EmailMessage): Promise<string[]> {
  try {
    await checkHost(s, true);
    const transport = nodemailer.createTransport({
      host: s.host,
      port: s.port,
      secure: s.security === 'ssl',
      requireTLS: s.security === 'starttls',
      ignoreTLS: s.security === 'none',
      ...(s.username ? { auth: { user: s.username, pass: password } } : {}),
      tls: { rejectUnauthorized: !s.ignoreTlsErrors },
      connectionTimeout: 10_000,
      greetingTimeout: 10_000,
      socketTimeout: 20_000,
      disableFileAccess: true,
      disableUrlAccess: true,
    });
    try {
      const info = await transport.sendMail({
        from: { name: 'NetAnalyzer', address: s.from },
        to: s.to,
        subject: msg.subject,
        text: msg.text,
        html: msg.html,
        messageId: `<${msg.id}@${s.from.split('@')[1]}>`,
        headers: { 'Auto-Submitted': 'auto-generated' },
      });
      return (info.rejected ?? []).map(String);
    } finally {
      transport.close();
    }
  } catch (err) {
    throw explain(err);
  }
}

const VENDOR_LABEL: Record<FirewallVendor, string> = { sonicwall: 'SonicWall', fortigate: 'FortiGate', aws: 'AWS' };
const esc = (v: string) => v.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
export const whenLabel = (ms: number) => new Date(ms).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' });

export function durationLabel(ms: number): string {
  const min = Math.max(0, Math.round(ms / 60_000));
  if (min < 1) return 'menos de 1 min';
  if (min < 60) return `${min} min`;
  const h = Math.floor(min / 60);
  if (h < 24) return min % 60 ? `${h} h ${min % 60} min` : `${h} h`;
  return h % 24 ? `${Math.floor(h / 24)} d ${h % 24} h` : `${Math.floor(h / 24)} d`;
}

export interface EmailItem {
  alert: Pick<AlertRecord, 'severity' | 'title' | 'description' | 'metricValue'>;
  startedMs: number;
  endedMs?: number;
}

const MAX_ITEMS = 30;

export function buildAlertEmail(kind: 'opened' | 'resolved', vendor: FirewallVendor, siteName: string, items: EmailItem[]): Omit<EmailMessage, 'id'> {
  const place = `${siteName} (${VENDOR_LABEL[vendor]})`;
  const back = kind === 'resolved';
  const one = items.length === 1 ? items[0] : null;
  const span = (i: EmailItem) => durationLabel((i.endedMs ?? i.startedMs) - i.startedMs);
  const subject = one
    ? `[NetAnalyzer] ${back ? 'Voltou ao normal' : 'Alerta'}: ${one.alert.title} - ${siteName}${back ? ` (durou ${span(one)})` : ''}`
    : `[NetAnalyzer] ${items.length} ${back ? 'alertas voltaram ao normal' : 'alertas'} - ${siteName}`;
  const heading = back ? `Voltou ao normal em ${place}` : `Alerta em ${place}`;
  const rows = items.slice(0, MAX_ITEMS).map((i) => ({
    title: i.alert.title,
    tag: back ? 'RESOLVIDO' : i.alert.severity === 'critical' ? 'CRÍTICO' : 'AVISO',
    color: back ? '#047857' : i.alert.severity === 'critical' ? '#b91c1c' : '#b45309',
    detail: back ? '' : `${i.alert.description} (${i.alert.metricValue})`,
    time: back ? `Início: ${whenLabel(i.startedMs)} · Fim: ${whenLabel(i.endedMs ?? i.startedMs)} · Duração: ${span(i)}` : `Início: ${whenLabel(i.startedMs)}`,
  }));
  const more = items.length > MAX_ITEMS ? `E mais ${items.length - MAX_ITEMS} alerta(s) no painel.` : '';
  const foot = 'Aviso automático do NetAnalyzer. Para mudar o que chega aqui, abra a central de alertas na Visão Geral.';
  return {
    subject: subject.replace(/\s+/g, ' ').slice(0, 200),
    text: [heading, '', ...rows.flatMap((r) => [`[${r.tag}] ${r.title}`, ...(r.detail ? [r.detail] : []), r.time, '']), ...(more ? [more, ''] : []), foot].join('\n'),
    html:
      `<div style="font-family:Arial,sans-serif;max-width:640px;color:#1f2937">` +
      `<h2 style="font-size:18px;margin:0 0 16px">${esc(heading)}</h2>` +
      rows
        .map(
          (r) =>
            `<div style="border-left:4px solid ${r.color};padding:8px 12px;margin:0 0 12px;background:#f9fafb">` +
            `<div style="font-size:12px;font-weight:bold;color:${r.color}">${r.tag}</div>` +
            `<div style="font-size:15px;font-weight:bold;margin:2px 0">${esc(r.title)}</div>` +
            (r.detail ? `<div style="font-size:14px;margin:4px 0">${esc(r.detail)}</div>` : '') +
            `<div style="font-size:13px;color:#4b5563">${esc(r.time)}</div></div>`
        )
        .join('') +
      (more ? `<p style="font-size:14px">${esc(more)}</p>` : '') +
      `<p style="font-size:12px;color:#6b7280">${esc(foot)}</p></div>`,
  };
}
