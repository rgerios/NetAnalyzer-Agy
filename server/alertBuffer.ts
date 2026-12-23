import { isAlertRelevant, isInternalBotnetContact } from './alertsEngine.ts';
import type { SyslogEvent } from './types.ts';

const MINUTE_MS = 60_000;
export const BOTNET_WINDOW_MS = 24 * 60 * MINUTE_MS;
const MAX_EVENTS = 100_000;
const MAX_CONTACTS = 5_000;

const timeOf = (ev: SyslogEvent) => Date.parse(ev.ingestedAt || '');
const byTime = (a: SyslogEvent, b: SyslogEvent) => timeOf(a) - timeOf(b);

/** Os alertas não usam o log cru nem os metadados: sem eles o evento ocupa uma fração da memória. */
function slim(ev: SyslogEvent): SyslogEvent {
  const { meta: _meta, ...rest } = ev;
  return { ...rest, raw: '' };
}

/**
 * Eventos que importam para os alertas, guardados pelo tempo da janela configurada. A janela geral em
 * memória é por quantidade e, com muito tráfego, cobre só alguns minutos: o alerta sumia sem ter sido
 * resolvido. Contatos internos com botnet ficam 24 h à parte, porque são raros e importam mais.
 */
export class AlertEventBuffer {
  private events: SyslogEvent[] = [];
  private contacts: SyslogEvent[] = [];
  private truncated = false;

  private readonly maxEvents: number;

  constructor(maxEvents = MAX_EVENTS) {
    this.maxEvents = maxEvents;
  }

  /** `incoming` em ordem cronológica. */
  add(incoming: SyslogEvent[]): void {
    for (const ev of incoming) {
      if (!Number.isFinite(timeOf(ev))) continue;
      if (isInternalBotnetContact(ev)) this.contacts.push(slim(ev));
      else if (isAlertRelevant(ev)) this.events.push(slim(ev));
    }
    if (this.events.length > this.maxEvents) {
      this.events = this.events.slice(-this.maxEvents);
      this.truncated = true;
    }
    if (this.contacts.length > MAX_CONTACTS) this.contacts = this.contacts.slice(-MAX_CONTACTS);
  }

  /** Completa com o que já estava no banco (na partida), sem repetir o que chegou nesse meio tempo. */
  seed(stored: SyslogEvent[]): void {
    const known = new Set([...this.events, ...this.contacts].map((e) => e.id));
    const current = [...this.events, ...this.contacts];
    this.events = [];
    this.contacts = [];
    this.add([...stored.filter((e) => !known.has(e.id)), ...current].sort(byTime));
  }

  /** Descarta o que saiu da janela e devolve do mais recente para o mais antigo. */
  read(nowMs: number, windowMin: number): { events: SyslogEvent[]; contacts: SyslogEvent[]; sinceMs: number } {
    const cutoff = nowMs - windowMin * MINUTE_MS;
    if (this.events.length > 0 && timeOf(this.events[0]) < cutoff) {
      this.events = this.events.filter((e) => timeOf(e) >= cutoff);
      this.truncated = false;
    }
    this.contacts = this.contacts.filter((e) => timeOf(e) >= nowMs - BOTNET_WINDOW_MS);
    const oldest = this.events[0] ? timeOf(this.events[0]) : cutoff;
    return {
      events: this.events.slice().reverse(),
      contacts: this.contacts.slice().reverse(),
      sinceMs: this.truncated ? Math.max(cutoff, oldest) : cutoff,
    };
  }
}
