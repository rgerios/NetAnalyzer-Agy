import dns from 'node:dns';
import net from 'node:net';
import type express from 'express';
import { ipScope } from '../../shared/destinations.ts';
import {
  MAX_HOSTS,
  MAX_TASKS,
  DNS_RECORD_TYPES,
  buildTasks,
  type DnsRecordType,
  isValidHostname,
  parseHosts,
  type TestMode,
  type TestStreamLine,
  type WhoisResult,
  type WhoisSeenInLogs,
} from '../../shared/troubleshooting.ts';
import type { createIntel } from '../intel.ts';
import type { FirewallSiteRecord } from '../types.ts';
import { dnsLookup, dnsReverse, lookupRawWhois, lookupRdap, pingHost, reverseDns, testTcp } from '../troubleshooting.ts';
import type { AsyncRouteWrapper } from './routeHelpers.ts';

export interface TroubleshootingRoutesOptions {
  router: express.Router;
  intel: ReturnType<typeof createIntel>;
  siteFor: (req: express.Request) => FirewallSiteRecord;
  asyncRoute: AsyncRouteWrapper;
}

const MAX_STREAMS = 3;
const WHOIS_TTL_MS = 10 * 60_000;
const WHOIS_CACHE_MAX = 300;

type ExternalWhois = Pick<WhoisResult, 'rdap' | 'rdapError' | 'raw' | 'rawServer'>;

function seenInLogs(site: FirewallSiteRecord, ip: string): WhoisSeenInLogs | null {
  let events = 0;
  let asSource = 0;
  let asDestination = 0;
  let blocked = 0;
  let first: string | null = null;
  let last: string | null = null;
  const ports = new Map<number, number>();
  for (const ev of site.syslogs) {
    const src = ev.srcIp === ip;
    const dst = ev.dstIp === ip;
    if (!src && !dst) continue;
    events += 1;
    if (src) asSource += 1;
    if (dst) asDestination += 1;
    if (ev.action === 'drop' || ev.action === 'deny' || ev.action === 'reset') blocked += 1;
    if (!first || ev.timestamp < first) first = ev.timestamp;
    if (!last || ev.timestamp > last) last = ev.timestamp;
    const port = dst ? ev.dstPort : ev.srcPort;
    if (port) ports.set(port, (ports.get(port) ?? 0) + 1);
  }
  if (events === 0) return null;
  const topPorts = [...ports.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([port, count]) => ({ port, count }));
  return { events, asSource, asDestination, blocked, firstSeen: first, lastSeen: last, topPorts };
}

export function registerTroubleshootingRoutes(opts: TroubleshootingRoutesOptions): void {
  const { router, intel, siteFor, asyncRoute } = opts;
  let activeStreams = 0;
  const whoisCache = new Map<string, { at: number; value: ExternalWhois }>();

  // Teste de portas e ping em fluxo (uma linha JSON por resultado)
  router.post('/troubleshooting/test', async (req, res) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const mode: TestMode = body.mode === 'ping' || body.mode === 'both' ? body.mode : 'tcp';
    const timeoutMs = Math.round(Math.min(10, Math.max(0.5, Number(body.timeout) || 1.5)) * 1000);
    const concurrency = Math.min(50, Math.max(1, Math.floor(Number(body.concurrency) || 25)));
    const checkSsl = body.checkSsl === true;
    const hostsRaw = String(body.hosts ?? '');
    const portsRaw = String(body.ports ?? '');

    const targets = parseHosts(hostsRaw);
    const uniqueHosts = [...new Set(targets.map((t) => t.host))];
    if (uniqueHosts.length === 0) {
      res.status(400).json({ error: 'Informe ao menos um host.' });
      return;
    }
    if (uniqueHosts.length > MAX_HOSTS) {
      res.status(400).json({ error: `Muitos hosts (máximo ${MAX_HOSTS}).` });
      return;
    }
    const bad = uniqueHosts.find((h) => !isValidHostname(h));
    if (bad) {
      res.status(400).json({ error: `Host inválido: "${bad.slice(0, 80)}".` });
      return;
    }
    const tasks = mode === 'ping' ? [] : buildTasks(hostsRaw, portsRaw);
    if (tasks.length > MAX_TASKS) {
      res.status(400).json({ error: `Testes demais por ciclo (${tasks.length}); o máximo é ${MAX_TASKS}.` });
      return;
    }
    if (activeStreams >= MAX_STREAMS) {
      res.status(429).json({ error: 'Já há testes em andamento. Aguarde terminar e tente de novo.' });
      return;
    }

    activeStreams += 1;
    let aborted = false;
    res.on('close', () => {
      aborted = true;
    });
    res.status(200);
    res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('X-Accel-Buffering', 'no');
    const send = (line: TestStreamLine) => {
      if (!aborted) res.write(`${JSON.stringify(line)}\n`);
    };

    try {
      send({ type: 'start', total: mode === 'ping' ? uniqueHosts.length : tasks.length, hosts: uniqueHosts.length, mode });
      const jobs: Array<() => Promise<void>> = [];
      if (mode === 'ping' || mode === 'both') {
        for (const h of uniqueHosts) jobs.push(async () => send({ type: 'ping', data: await pingHost(h, Math.min(timeoutMs, 3000)) }));
      }
      for (const t of tasks) jobs.push(async () => send({ type: 'tcp', data: await testTcp(t.host, t.port, timeoutMs, checkSsl) }));
      let next = 0;
      const worker = async () => {
        while (!aborted && next < jobs.length) {
          const job = jobs[next];
          next += 1;
          await job().catch(() => undefined);
        }
      };
      await Promise.all(Array.from({ length: Math.min(concurrency, jobs.length) }, worker));
      send({ type: 'done' });
    } catch (err) {
      send({ type: 'error', message: err instanceof Error ? err.message : 'Falha no teste.' });
    } finally {
      activeStreams -= 1;
      if (!aborted) res.end();
    }
  });

  // DNS (dig / nslookup): resolvedor restrito aos presets para o servidor não virar proxy DNS
  router.get(
    '/troubleshooting/dns',
    asyncRoute(async (req, res) => {
      const name = String(req.query.q ?? '').trim().replace(/^https?:\/\//i, '').split('/')[0].replace(/\.$/, '');
      if (!name || name.length > 253 || !isValidHostname(name)) {
        res.status(400).json({ error: 'Informe um domínio ou IP válido.' });
        return;
      }
      const server = String(req.query.server ?? 'system');
      const typeRaw = String(req.query.type ?? 'A').toUpperCase();
      if (net.isIP(name)) {
        res.json(await dnsReverse(name, server));
        return;
      }
      const types: DnsRecordType[] =
        typeRaw === 'ALL' ? ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA'] : (DNS_RECORD_TYPES as readonly string[]).includes(typeRaw) ? [typeRaw as DnsRecordType] : [];
      if (types.length === 0) {
        res.status(400).json({ error: 'Tipo de registro não suportado.' });
        return;
      }
      res.json(await dnsLookup(name, types, server));
    })
  );

  // WHOIS / informações de um IP (ou domínio): inteligência local + RDAP + WHOIS + visto nos logs
  router.get(
    '/troubleshooting/whois',
    asyncRoute(async (req, res) => {
      const query = String(req.query.q ?? '').trim().replace(/^https?:\/\//i, '').split('/')[0];
      if (!query || query.length > 253 || !isValidHostname(query)) {
        res.status(400).json({ error: 'Informe um IP ou domínio válido.' });
        return;
      }
      let ip = query;
      let kind: 'ip' | 'domain' = 'ip';
      let resolved: string[] = [];
      if (!net.isIP(query)) {
        kind = 'domain';
        try {
          resolved = (await dns.promises.lookup(query, { all: true })).map((r) => r.address);
        } catch {
          res.status(404).json({ error: `Não foi possível resolver "${query}".` });
          return;
        }
        if (resolved.length === 0) {
          res.status(404).json({ error: `Nenhum endereço encontrado para "${query}".` });
          return;
        }
        ip = resolved.find((a) => net.isIPv4(a) && ipScope(a) === 'public') ?? resolved[0];
      }
      const scope = ipScope(ip);
      const lookup = intel.lookup(ip);

      let external: ExternalWhois = { rdap: null, rdapError: null, raw: null, rawServer: null };
      if (scope === 'public') {
        const hit = whoisCache.get(ip);
        if (hit && Date.now() - hit.at < WHOIS_TTL_MS) {
          external = hit.value;
        } else {
          const [rdap, raw] = await Promise.allSettled([lookupRdap(ip), lookupRawWhois(ip)]);
          external = {
            rdap: rdap.status === 'fulfilled' ? rdap.value : null,
            rdapError: rdap.status === 'rejected' ? (rdap.reason instanceof Error ? rdap.reason.message : 'RDAP indisponível.') : null,
            raw: raw.status === 'fulfilled' ? raw.value.text : null,
            rawServer: raw.status === 'fulfilled' ? raw.value.server : null,
          };
          if (external.rdap || external.raw) {
            if (whoisCache.size >= WHOIS_CACHE_MAX) {
              const oldest = whoisCache.keys().next().value;
              if (oldest !== undefined) whoisCache.delete(oldest);
            }
            whoisCache.set(ip, { at: Date.now(), value: external });
          }
        }
      }

      const result: WhoisResult = {
        query,
        kind,
        ip,
        resolved,
        scope: scope === 'multicast' ? 'multicast' : scope === 'internal' ? 'internal' : 'public',
        reverseDns: await reverseDns(ip),
        country: lookup.country,
        asn: lookup.asn,
        asnOrg: lookup.asnOrg,
        threats: lookup.threats,
        ...external,
        seenInLogs: seenInLogs(siteFor(req), ip),
        generatedAt: new Date().toISOString(),
      };
      res.json(result);
    })
  );
}
