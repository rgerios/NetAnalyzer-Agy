/** Tipos e analisadores compartilhados da página Troubleshooting (teste de portas, ping e WHOIS). */

export const MAX_HOSTS = 50;
export const MAX_TASKS = 500;
export const MAX_RANGE = 100;

export type TestMode = 'tcp' | 'ping' | 'both';

export interface TestRequest {
  hosts: string;
  ports: string;
  mode: TestMode;
  timeout: number;
  concurrency: number;
  checkSsl: boolean;
}

export interface TcpResult {
  host: string;
  port: number;
  status: 'OPEN' | 'CLOSED' | 'TIMEOUT' | 'ERROR' | 'BLOCKED';
  open: boolean;
  latencyMs: number | null;
  resolvedIp: string | null;
  banner: string;
  error: string | null;
  sslInfo: string | null;
}

export interface PingResult {
  host: string;
  success: boolean;
  rttMs: number | null;
  error: string | null;
}

/** Linhas do fluxo (NDJSON) devolvido pelo servidor. */
export type TestStreamLine =
  | { type: 'start'; total: number; hosts: number; mode: TestMode }
  | { type: 'tcp'; data: TcpResult }
  | { type: 'ping'; data: PingResult }
  | { type: 'done' }
  | { type: 'error'; message: string };

export function parsePorts(input: string): number[] {
  const ports = new Set<number>();
  for (const raw of String(input ?? '').replace(/;/g, ',').split(',')) {
    const part = raw.trim();
    if (!part) continue;
    if (part.includes('-')) {
      const [a, b] = part.split('-').map((x) => Number.parseInt(x.trim(), 10));
      if (!Number.isInteger(a) || !Number.isInteger(b)) continue;
      const start = Math.min(a, b);
      const end = Math.min(Math.max(a, b), start + MAX_RANGE);
      for (let p = start; p <= end; p += 1) if (p >= 1 && p <= 65535) ports.add(p);
    } else {
      const p = Number.parseInt(part, 10);
      if (Number.isInteger(p) && String(p) === part && p >= 1 && p <= 65535) ports.add(p);
    }
  }
  return [...ports].sort((x, y) => x - y);
}

export interface HostTarget {
  host: string;
  port: number | null;
}

/** Hosts separados por linha ou vírgula; aceita `host:porta`, ignora comentários (#) e esquemas http(s). */
export function parseHosts(input: string): HostTarget[] {
  const out: HostTarget[] = [];
  for (const line of String(input ?? '').replace(/,/g, '\n').split('\n')) {
    let item = line.trim();
    if (!item || item.startsWith('#')) continue;
    item = item.replace(/^https?:\/\//i, '').split('/')[0];
    const m = /^([^:[\]]+):(\d{1,5})$/.exec(item);
    if (m) {
      const port = Number(m[2]);
      if (port >= 1 && port <= 65535) {
        out.push({ host: m[1].trim(), port });
        continue;
      }
    }
    out.push({ host: item, port: null });
  }
  return out;
}

export function buildTasks(hostsRaw: string, portsRaw: string): Array<{ host: string; port: number }> {
  const defaults = parsePorts(portsRaw);
  const ports = defaults.length > 0 ? defaults : [80, 443];
  const tasks: Array<{ host: string; port: number }> = [];
  for (const t of parseHosts(hostsRaw)) {
    if (t.port) tasks.push({ host: t.host, port: t.port });
    else for (const p of ports) tasks.push({ host: t.host, port: p });
  }
  return tasks;
}

/** Hosts válidos: nome DNS ou IP, sem caminho, credenciais ou caracteres estranhos. */
export function isValidHostname(host: string): boolean {
  if (!host || host.length > 253) return false;
  return /^[A-Za-z0-9]([A-Za-z0-9.\-_]*[A-Za-z0-9])?$/.test(host) || /^[0-9a-fA-F:]+$/.test(host);
}

// ---------------------------------------------------------------------------
// WHOIS / IP
// ---------------------------------------------------------------------------

export interface WhoisContact {
  role: string;
  name: string | null;
  email: string | null;
}

export interface WhoisSeenInLogs {
  events: number;
  asSource: number;
  asDestination: number;
  blocked: number;
  firstSeen: string | null;
  lastSeen: string | null;
  topPorts: Array<{ port: number; count: number }>;
}

export interface WhoisResult {
  query: string;
  kind: 'ip' | 'domain';
  ip: string;
  /** IPs a que o domínio resolve (quando a consulta é um nome). */
  resolved: string[];
  scope: 'public' | 'internal' | 'multicast';
  reverseDns: string | null;
  country: string | null;
  asn: number | null;
  asnOrg: string | null;
  threats: Array<{ list: string; category: string }>;
  rdap: {
    source: string;
    handle: string | null;
    name: string | null;
    type: string | null;
    range: string | null;
    cidr: string[];
    country: string | null;
    status: string[];
    registeredAt: string | null;
    changedAt: string | null;
    organization: string | null;
    remarks: string[];
    contacts: WhoisContact[];
  } | null;
  rdapError: string | null;
  raw: string | null;
  rawServer: string | null;
  seenInLogs: WhoisSeenInLogs | null;
  generatedAt: string;
}

// ---------------------------------------------------------------------------
// DNS (estilo dig / nslookup)
// ---------------------------------------------------------------------------

export const DNS_RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'SRV', 'CAA'] as const;
export type DnsRecordType = (typeof DNS_RECORD_TYPES)[number];
export const DNS_SERVER_PRESETS: Record<string, { label: string; ip: string | null }> = {
  system: { label: 'Resolver do servidor', ip: null },
  cloudflare: { label: 'Cloudflare 1.1.1.1', ip: '1.1.1.1' },
  google: { label: 'Google 8.8.8.8', ip: '8.8.8.8' },
  quad9: { label: 'Quad9 9.9.9.9', ip: '9.9.9.9' },
};

export interface DnsAnswer {
  type: string;
  data: string;
}

export interface DnsResult {
  query: string;
  types: string[];
  server: string;
  /** NOERROR, NXDOMAIN (nome não existe), NODATA (existe, mas sem esse tipo) ou erro do resolvedor. */
  status: string;
  ms: number;
  answers: DnsAnswer[];
}
