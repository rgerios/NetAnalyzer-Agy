import { ipScope, isIpAddress } from '../shared/destinations.ts';
import type {
  BehaviorCountry,
  BehaviorFlow,
  BehaviorIp,
  BehaviorOrigin,
  BehaviorReport,
  BehaviorThreatCategory,
} from '../shared/behavior.ts';
import type { Intel, IntelLookup } from './intel.ts';
import type { SyslogEvent } from './types.ts';

const MAX_IPS_TRACKED = 30_000;
// Na primeira carga mostra o último minuto (ajustável, útil para demonstração com logs antigos)
const DEFAULT_FLOW_WINDOW_MS = Math.max(1000, Number(process.env.BEHAVIOR_FLOW_WINDOW_MS) || 60_000);
const MAX_FLOWS = 500;

const PERIOD_BLOCK_FLOWS = 120;

/**
 * Bloqueios do período inteiro para o mapa. Nos lotes recentes eles quase não aparecem (na AWS o
 * WAF bloqueia poucos por minuto e os lotes são dominados pelo ALB), e o monitor ficava sem nenhum
 * bloqueio animado. Distribui até PERIOD_BLOCK_FLOWS por país, proporcional aos bloqueios de cada um
 * (todo país com bloqueio aparece ao menos uma vez), espalhados no intervalo do lote.
 */
export function periodBlockFlows(
  countries: Array<{ code: string; blocked: number }>,
  batch: Array<{ at: string; blocked: boolean }>,
  recentBlocked: number
): BehaviorFlow[] {
  const blocked = countries.filter((c) => c.blocked > 0 && c.code);
  const total = blocked.reduce((n, c) => n + c.blocked, 0);
  if (total === 0 || recentBlocked >= 20) return [];
  const times = batch.map((f) => Date.parse(f.at)).filter(Number.isFinite);
  const end = times.length ? Math.max(...times) : Date.now();
  const start = times.length ? Math.min(...times) : end - 60_000;
  const span = Math.max(1, end - start);
  // proporcional ao tamanho do lote: não inunda o mapa a cada atualização de 5 s
  const budget = Math.min(PERIOD_BLOCK_FLOWS, total, Math.max(12, Math.round(batch.length * 0.25)));
  const out: BehaviorFlow[] = [];
  for (const c of blocked) {
    const k = Math.max(1, Math.round((budget * c.blocked) / total));
    for (let i = 0; i < k; i += 1) out.push({ at: '', country: c.code, blocked: true, threat: false, fromPeriod: true });
  }
  // intercala os países e espalha no tempo do lote
  out.sort((a, b) => (a.country < b.country ? -1 : 1));
  const mixed = out.map((f, i) => ({ f, key: (i * 0.618034) % 1 })).sort((a, b) => a.key - b.key).map((x) => x.f);
  mixed.forEach((f, i) => {
    f.at = new Date(start + ((i + 0.5) / mixed.length) * span).toISOString();
  });
  return mixed;
}

/** Amostra para o mapa: todos os bloqueados/ameaças (até max/2, espaçados) + liberadas espaçadas; em ordem de tempo. */
export function sampleFlows<T extends { ms: number; blocked: boolean; threat: boolean }>(recent: T[], max: number): T[] {
  if (recent.length <= max) return recent;
  const spread = (list: T[], n: number) => {
    if (list.length <= n) return list;
    const step = list.length / n;
    return Array.from({ length: n }, (_, i) => list[Math.floor(i * step)]);
  };
  const special = recent.filter((f) => f.blocked || f.threat);
  const normal = recent.filter((f) => !f.blocked && !f.threat);
  const keep = spread(special, Math.floor(max / 2));
  const rest = spread(normal, max - keep.length);
  return [...keep, ...rest].sort((a, b) => a.ms - b.ms);
}
const FALLBACK_ORIGIN = 'BR';

interface IpAcc {
  ip: string;
  lookup: IntelLookup;
  connections: number;
  blocked: number;
  bytes: number;
  sources: Map<string, number>;
  lastSeen: string | null;
  /** País de reserva (o do log), quando o GeoIP não conhece o IP. */
  fallbackCountry?: string | null;
}

/**
 * Conexões já agregadas por origem, destino e porta. O banco faz essa agregação sobre TODO o período
 * (sem o teto de leitura de eventos); sem banco, `groupsFromEvents` faz o mesmo em memória.
 */
export interface BehaviorGroup {
  src: string;
  dst: string;
  proto: string;
  port: string;
  blocked: boolean;
  c: number;
  bytes: number;
  /** Última vez em que o grupo apareceu (ISO). */
  last: string | null;
  /** País informado pelo próprio log (WAF da AWS), usado quando o GeoIP não resolve o IP. */
  zone?: string;
}

const zoneCountry = (z: string | null | undefined): string | null => {
  const v = (z || '').trim().toUpperCase();
  return /^[A-Z]{2}$/.test(v) ? v : null;
};

export function groupsFromEvents(events: SyslogEvent[]): BehaviorGroup[] {
  const map = new Map<string, BehaviorGroup>();
  for (const ev of events) {
    if (ev.action === 'system') continue;
    const dst = (ev.dstIp || '').trim();
    if (!dst || dst === '-') continue;
    const src = (ev.srcIp || '').trim();
    const blocked = isBlocked(ev.action);
    const proto = (ev.protocol || '').toLowerCase().split('/')[0];
    const port = ev.dstPort === null || ev.dstPort === undefined ? '' : String(ev.dstPort);
    const key = `${src}|${dst}|${proto}|${port}|${blocked ? 1 : 0}`;
    const seen = ev.ingestedAt || ev.timestamp || null;
    let g = map.get(key);
    if (!g) {
      g = { src, dst, proto, port, blocked, c: 0, bytes: 0, last: null };
      map.set(key, g);
    }
    if (!g.zone) {
      const z = zoneCountry(ev.srcZone);
      if (z) g.zone = z;
    }
    if (!ev.continued) g.c += 1;
    g.bytes += (ev.bytesSent || 0) + (ev.bytesRcvd || 0);
    if (seen && (!g.last || seen > g.last)) g.last = seen;
  }
  return [...map.values()];
}

/**
 * IP público da conexão e o "outro lado". Normalmente é o destino; com `inbound` (AWS), quando o
 * destino não é um IP público, usa a origem (o cliente que chegou da internet).
 */
export function remoteOfPair(srcIp: string, dstIp: string, inbound: boolean): { ip: string; peer: string } | null {
  const dst = (dstIp || '').trim();
  if (dst && dst !== '-' && isIpAddress(dst) && ipScope(dst) === 'public') return { ip: dst, peer: srcIp };
  if (inbound) {
    const src = (srcIp || '').trim();
    if (src && src !== '-' && isIpAddress(src) && ipScope(src) === 'public') return { ip: src, peer: dstIp };
  }
  return null;
}

export function remoteIpOf(ev: SyslogEvent, inbound: boolean): { ip: string; peer: string } | null {
  return remoteOfPair(ev.srcIp, ev.dstIp, inbound);
}

const isBlocked = (action: string) => action === 'drop' || action === 'deny' || action === 'reset';

export function buildBehaviorReport(params: {
  /** Eventos brutos (modo sem banco e testes). Ignorado se `groups` for informado. */
  events?: SyslogEvent[];
  /** Conexões agregadas (agregação do banco sobre o período inteiro). */
  groups?: BehaviorGroup[];
  /** Eventos recentes para as partículas do tempo real (padrão: `events`). */
  recentEvents?: SyslogEvent[];
  minutes: number;
  intel: Intel;
  origin: BehaviorOrigin;
  /** Só devolve em `flows` as conexões ingeridas depois deste instante (ISO). */
  since?: string;
  dataSource: 'memory' | 'database';
  truncated: boolean;
  /** AWS: o tráfego vem da internet para a nuvem, então o IP público é a origem. */
  inbound?: boolean;
}): BehaviorReport {
  const { intel } = params;
  const inbound = params.inbound === true;
  const groups = params.groups ?? groupsFromEvents(params.events ?? []);
  const recentSource = params.recentEvents ?? params.events ?? [];
  const ips = new Map<string, IpAcc>();
  const lookups = new Map<string, IntelLookup>();
  const countries = new Map<string, BehaviorCountry & { ipSet: Set<string>; threatSet: Set<string> }>();
  const recent: Array<BehaviorFlow & { ms: number }> = [];
  const sinceMs = params.since ? Date.parse(params.since) : NaN;
  const flowCutoff = Number.isFinite(sinceMs) ? sinceMs : Date.now() - DEFAULT_FLOW_WINDOW_MS;
  let analyzed = 0;
  let blockedTotal = 0;
  let threatConnections = 0;
  let unknownConnections = 0;
  let connectionsTotal = 0;

  const lookupOf = (ip: string): IntelLookup => {
    let l = lookups.get(ip);
    if (!l) {
      l = intel.lookup(ip);
      lookups.set(ip, l);
    }
    return l;
  };

  for (const g of groups) {
    const remote = remoteOfPair(g.src, g.dst, inbound);
    if (!remote) continue;
    const dst = remote.ip;
    const lookup = lookupOf(dst);
    const country = lookup.country || (inbound ? zoneCountry(g.zone) : null);
    const blocked = g.blocked;
    const threat = lookup.threats.length > 0;

    analyzed += g.c;
    connectionsTotal += g.c;
    if (blocked) blockedTotal += g.c;
    if (threat) threatConnections += g.c;

    let acc = ips.get(dst);
    if (!acc && ips.size < MAX_IPS_TRACKED) {
      acc = { ip: dst, lookup, connections: 0, blocked: 0, bytes: 0, sources: new Map(), lastSeen: null, fallbackCountry: country };
      ips.set(dst, acc);
    }
    if (acc) {
      acc.connections += g.c;
      if (blocked) acc.blocked += g.c;
      acc.bytes += g.bytes;
      if (remote.peer && (acc.sources.has(remote.peer) || acc.sources.size < 50)) {
        acc.sources.set(remote.peer, (acc.sources.get(remote.peer) ?? 0) + g.c);
      }
      if (g.last && (!acc.lastSeen || g.last > acc.lastSeen)) acc.lastSeen = g.last;
    }

    if (!country) {
      unknownConnections += g.c;
    } else {
      let c = countries.get(country);
      if (!c) {
        c = {
          code: country,
          connections: 0,
          blocked: 0,
          bytes: 0,
          ips: 0,
          threatIps: 0,
          ipSet: new Set(),
          threatSet: new Set(),
        };
        countries.set(country, c);
      }
      c.connections += g.c;
      if (blocked) c.blocked += g.c;
      c.bytes += g.bytes;
      c.ipSet.add(dst);
      if (threat) c.threatSet.add(dst);
    }
  }

  // Partículas do tempo real: cada uma é uma conexão recente de verdade
  const collectFlows = (cutoffMs: number) => {
    for (const ev of recentSource) {
      if (ev.action === 'system') continue;
      const remote = remoteOfPair(ev.srcIp, ev.dstIp, inbound);
      if (!remote) continue;
      const seen = ev.ingestedAt || ev.timestamp || null;
      const ms = seen ? Date.parse(seen) : NaN;
      if (!Number.isFinite(ms) || ms <= cutoffMs || recent.length >= 20_000) continue;
      const lookup = lookupOf(remote.ip);
      const flowCountry = lookup.country || (inbound ? zoneCountry(ev.srcZone) : null);
      if (!flowCountry) continue;
      recent.push({
        at: seen as string,
        country: flowCountry,
        blocked: isBlocked(ev.action),
        threat: lookup.threats.length > 0,
        ms,
      });
    }
  };
  collectFlows(flowCutoff);
  // AWS entrega logs em lotes: entre dois lotes não há conexão nova e o mapa ficaria parado.
  // Sem novidades, reproduz os eventos mais recentes da janela para o mapa continuar vivo.
  let flowsReplay = false;
  if (inbound && recent.length === 0) {
    const windowMs = Math.max(5, params.minutes > 0 ? Math.min(params.minutes, 60) : 15) * 60_000;
    collectFlows(Date.now() - windowMs);
    flowsReplay = recent.length > 0;
  }

  const countryList: BehaviorCountry[] = [...countries.values()]
    .map(({ ipSet, threatSet, ...c }) => ({ ...c, ips: ipSet.size, threatIps: threatSet.size }))
    .sort((a, b) => b.connections - a.connections);

  const toIp = (a: IpAcc): BehaviorIp => ({
    ip: a.ip,
    country: a.lookup.country || a.fallbackCountry || null,
    asn: a.lookup.asn,
    asnOrg: a.lookup.asnOrg,
    connections: a.connections,
    blocked: a.blocked,
    bytes: a.bytes,
    threats: [...new Set(a.lookup.threats.map((t) => t.list))],
    categories: [...new Set(a.lookup.threats.map((t) => t.category))] as BehaviorThreatCategory[],
    topSources: [...a.sources.entries()]
      .sort((x, y) => y[1] - x[1])
      .slice(0, 5)
      .map(([ip, count]) => ({ ip, count })),
    lastSeen: a.lastSeen,
  });

  const all = [...ips.values()].sort((a, b) => b.connections - a.connections);
  recent.sort((a, b) => a.ms - b.ms);
  // Bloqueios e ameaças são raros (ex.: GeoIP do WAF, < 1%): numa amostra uniforme quase nunca
  // apareciam no mapa. Entram todos (até metade da amostra); as liberadas preenchem o resto.
  const flowsBlockedTotal = recent.filter((f) => f.blocked).length;
  const flowsThreatTotal = recent.filter((f) => f.threat).length;
  const flowsSampleEvery = Math.max(1, Math.ceil(recent.length / MAX_FLOWS));
  const flows: BehaviorFlow[] = sampleFlows(recent, MAX_FLOWS).map(({ ms: _ms, ...f }) => f);
  flows.push(...periodBlockFlows(countryList, flows, flowsBlockedTotal));
  flows.sort((a, b) => Date.parse(a.at) - Date.parse(b.at));

  return {
    generatedAt: new Date().toISOString(),
    minutes: params.minutes,
    origin: params.origin,
    analyzedEvents: analyzed,
    publicIps: ips.size,
    totals: {
      connections: connectionsTotal,
      blocked: blockedTotal,
      countries: countryList.length,
      threatConnections,
      unknownConnections,
    },
    countries: countryList,
    ips: all.slice(0, 150).map(toIp),
    threats: all.filter((a) => a.lookup.threats.length > 0).slice(0, 100).map(toIp),
    flows,
    flowsTotal: recent.length,
    flowsBlockedTotal,
    flowsThreatTotal,
    flowsReplay,
    flowsSampleEvery,
    intel: intelStatus(intel),
    dataSource: params.dataSource,
    truncated: params.truncated,
  };
}

const intelStatus = (intel: Intel) => intel.status();

// --- País do firewall, descoberto automaticamente -----------------------------------------------------

/**
 * Descobre onde o firewall está sem configuração: 1) IP público de uma interface WAN; 2) IP de origem
 * traduzido (NAT) mais frequente nos logs, que é o IP público que a internet enxerga; 3) Brasil.
 */
export function detectOrigin(events: SyslogEvent[], wanIps: string[], intel: Intel): BehaviorOrigin {
  for (const ip of wanIps) {
    if (isIpAddress(ip) && ipScope(ip) === 'public') {
      const country = intel.lookup(ip).country;
      if (country) return { country, ip, source: 'wan' };
    }
  }
  const counts = new Map<string, number>();
  for (const ev of events) {
    const ip = (ev.natSrcIp || '').trim();
    if (!ip || !isIpAddress(ip) || ipScope(ip) !== 'public') continue;
    counts.set(ip, (counts.get(ip) ?? 0) + 1);
  }
  const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1]);
  for (const [ip] of sorted.slice(0, 5)) {
    const country = intel.lookup(ip).country;
    if (country) return { country, ip, source: 'nat' };
  }
  return { country: FALLBACK_ORIGIN, ip: null, source: 'fallback' };
}
