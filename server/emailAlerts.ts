import { randomUUID } from 'node:crypto';
import type { EmailQueueStatus, EmailTopic } from '../shared/types.ts';
import { appLog } from './appLogger.ts';
import { buildAlertEmail, EmailSendError, topicOf, whenLabel, type EmailItem, type EmailMessage } from './email.ts';
import type { AlertRecord, EmailSettings, FirewallVendor } from './types.ts';

const MIN = 60_000;
/** Espera entre tentativas depois de falhas seguidas. */
const RETRY_MIN = [1, 2, 5, 10, 15, 30];
const AUTH_RETRY_MIN = 30;
const KEEP_MS = 48 * 60 * MIN;
const MAX_QUEUE = 200;
const MAX_REFUSALS = 5;
/** Alerta que some e volta logo (varredura, por exemplo) não gera outro e-mail neste intervalo. */
const QUIET_MS = 60 * MIN;
const LATE_MS = 5 * MIN;

/** Situações com começo e fim: esperam para confirmar e avisam quando voltam. */
const STATE_TOPICS = new Set<EmailTopic>(['link', 'port', 'vpn', 'collector', 'resource']);

interface Incident {
  siteId: string;
  topic: EmailTopic;
  alert: EmailItem['alert'];
  startedMs: number;
  /** pending: aguarda confirmar; notified: avisado; recovering: voltou, aguarda confirmar; quiet: sumiu, sem novo aviso. */
  phase: 'pending' | 'notified' | 'recovering' | 'quiet';
  sinceMs: number;
}

interface Queued extends EmailMessage {
  createdMs: number;
  refusals: number;
}

export interface EmailState {
  incidents: Record<string, Incident>;
  queue: Queued[];
  failures: number;
  nextTryMs: number;
  lastSentAt: string | null;
  lastError: string | null;
}

const emptyState = (): EmailState => ({ incidents: {}, queue: [], failures: 0, nextTryMs: 0, lastSentAt: null, lastError: null });

interface Deps {
  vendor: FirewallVendor;
  load: () => Promise<Partial<EmailState> | null>;
  save: (state: EmailState) => Promise<void>;
  send: (settings: EmailSettings, msg: EmailMessage) => Promise<string[]>;
}

/** Decide quais alertas viram e-mail e cuida da fila, que sobrevive a queda de internet e reinício. */
export function createEmailAlerts({ vendor, load, save, send }: Deps) {
  let state = emptyState();
  let dirty = false;
  let sending = false;
  let saving: Promise<void> = Promise.resolve();

  const persist = (): Promise<void> => {
    saving = saving.then(async () => {
      if (!dirty) return;
      dirty = false;
      try {
        await save(state);
      } catch (err) {
        dirty = true;
        console.error(`[${vendor}] Falha ao gravar a fila de e-mails:`, err instanceof Error ? err.message : err);
      }
    });
    return saving;
  };

  const enqueue = (kind: 'opened' | 'resolved', siteName: string, items: EmailItem[], nowMs: number) => {
    if (items.length === 0) return;
    state.queue.push({ id: randomUUID(), createdMs: nowMs, refusals: 0, ...buildAlertEmail(kind, vendor, siteName, items) });
    if (state.queue.length > MAX_QUEUE) state.queue.splice(0, state.queue.length - MAX_QUEUE);
    dirty = true;
  };

  return {
    async init(): Promise<void> {
      state = { ...emptyState(), ...((await load().catch(() => null)) ?? {}) };
    },

    status(): EmailQueueStatus {
      return { queued: state.queue.length, lastSentAt: state.lastSentAt, lastError: state.lastError };
    },

    /** Compara os alertas ativos da localidade com o que já foi avisado. */
    observe(site: { id: string; name: string }, active: AlertRecord[], settings: EmailSettings, nowMs = Date.now()): void {
      if (!settings.enabled) return;
      const delayMs = settings.delayMinutes * MIN;
      const opened: EmailItem[] = [];
      const resolved: EmailItem[] = [];
      const seen = new Set<string>();

      for (const alert of active) {
        const topic = topicOf(alert);
        if (!settings.topics.includes(topic)) continue;
        const key = `${site.id}|${alert.id}`;
        seen.add(key);
        let inc = state.incidents[key];
        if (!inc) {
          const { severity, title, description, metricValue } = alert;
          inc = { siteId: site.id, topic, alert: { severity, title, description, metricValue }, startedMs: Date.parse(alert.firstSeenAt) || nowMs, phase: 'pending', sinceMs: nowMs };
          state.incidents[key] = inc;
          dirty = true;
        }
        if (inc.phase === 'pending' && (!STATE_TOPICS.has(inc.topic) || nowMs - inc.sinceMs >= delayMs)) {
          inc.phase = 'notified';
          opened.push({ alert: inc.alert, startedMs: inc.startedMs });
          dirty = true;
        } else if (inc.phase === 'recovering' || inc.phase === 'quiet') {
          // Oscilou: continua sendo a mesma ocorrência, sem novo e-mail
          inc.phase = 'notified';
          dirty = true;
        }
      }

      for (const [key, inc] of Object.entries(state.incidents)) {
        if (inc.siteId !== site.id || seen.has(key)) continue;
        if (inc.phase === 'pending' || !settings.topics.includes(inc.topic)) {
          delete state.incidents[key];
          dirty = true;
          continue;
        }
        if (inc.phase === 'notified') {
          inc.phase = STATE_TOPICS.has(inc.topic) ? 'recovering' : 'quiet';
          inc.sinceMs = nowMs;
          dirty = true;
        }
        if (inc.phase === 'recovering' && nowMs - inc.sinceMs >= delayMs) {
          resolved.push({ alert: inc.alert, startedMs: inc.startedMs, endedMs: inc.sinceMs });
          delete state.incidents[key];
          dirty = true;
        } else if (inc.phase === 'quiet' && nowMs - inc.sinceMs >= QUIET_MS) {
          delete state.incidents[key];
          dirty = true;
        }
      }

      enqueue('opened', site.name, opened, nowMs);
      enqueue('resolved', site.name, resolved, nowMs);
    },

    /** Envia o que está na fila, do mais antigo ao mais novo. Uma falha adia o resto. */
    async flush(settings: EmailSettings, siteIds: string[], nowMs = Date.now()): Promise<void> {
      if (sending) return;
      if (!settings.enabled) {
        if (state.queue.length > 0 || Object.keys(state.incidents).length > 0) {
          state.queue = [];
          state.incidents = {};
          dirty = true;
        }
        return persist();
      }
      sending = true;
      try {
        for (const [key, inc] of Object.entries(state.incidents)) {
          if (siteIds.includes(inc.siteId)) continue;
          delete state.incidents[key];
          dirty = true;
        }
        const expired = state.queue.filter((m) => nowMs - m.createdMs > KEEP_MS);
        if (expired.length > 0) {
          state.queue = state.queue.filter((m) => !expired.includes(m));
          dirty = true;
          appLog.error(vendor, 'email', `${expired.length} e-mail(s) de alerta descartado(s) após 48 h sem conseguir enviar`, state.lastError ?? '');
        }
        // Grava antes de enviar: se o servidor cair agora, o aviso não se perde
        await persist();

        while (state.queue.length > 0 && nowMs >= state.nextTryMs) {
          const msg = state.queue[0];
          const late = nowMs - msg.createdMs > LATE_MS ? `Este aviso é de ${whenLabel(msg.createdMs)} e saiu com atraso porque o servidor de e-mail não respondeu antes.` : '';
          try {
            const rejected = await send(settings, late ? { ...msg, text: `${late}\n\n${msg.text}`, html: `<p style="font-family:Arial,sans-serif;font-size:13px;color:#b45309">${late}</p>${msg.html}` } : msg);
            state.queue = state.queue.filter((m) => m !== msg);
            state.failures = 0;
            state.nextTryMs = 0;
            state.lastSentAt = new Date().toISOString();
            state.lastError = rejected.length > 0 ? `O servidor recusou: ${rejected.join(', ')}` : null;
            if (rejected.length > 0) appLog.warn(vendor, 'email', 'E-mail de alerta recusado para parte dos destinatários', rejected.join(', '));
          } catch (err) {
            const reason = err instanceof Error ? err.message : String(err);
            if (state.failures === 0) appLog.warn(vendor, 'email', 'Falha ao enviar e-mail de alerta; nova tentativa automática', reason);
            state.lastError = reason;
            const wait = err instanceof EmailSendError && err.auth ? AUTH_RETRY_MIN : RETRY_MIN[Math.min(state.failures, RETRY_MIN.length - 1)];
            state.failures += 1;
            state.nextTryMs = nowMs + wait * MIN;
            if (err instanceof EmailSendError && err.permanent && (msg.refusals += 1) >= MAX_REFUSALS) {
              state.queue = state.queue.filter((m) => m !== msg);
              appLog.error(vendor, 'email', `E-mail de alerta descartado: recusado ${MAX_REFUSALS} vezes`, `${msg.subject}: ${reason}`);
            }
          }
          dirty = true;
          await persist();
        }
      } finally {
        sending = false;
      }
    },

    /** Configuração nova ou teste que funcionou: tenta a fila já. */
    retryNow(): void {
      state.failures = 0;
      state.nextTryMs = 0;
      state.lastError = null;
      dirty = true;
    },

    persist,
  };
}
