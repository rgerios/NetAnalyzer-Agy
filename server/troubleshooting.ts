import { execFile } from 'node:child_process';
import dns from 'node:dns';
import net from 'node:net';
import os from 'node:os';
import tls from 'node:tls';
import type { PingResult, TcpResult, WhoisContact, WhoisResult } from '../shared/troubleshooting.ts';
import { resolveSafeTestTarget } from './securityGuards.ts';

// ---------------------------------------------------------------------------
// Teste TCP (com banner e, opcionalmente, handshake TLS)
// ---------------------------------------------------------------------------

export async function testTcp(host: string, port: number, timeoutMs: number, checkSsl: boolean): Promise<TcpResult> {
  const result: TcpResult = { host, port, status: 'ERROR', open: false, latencyMs: null, resolvedIp: null, banner: '', error: null, sslInfo: null };
  let ip: string;
  try {
    ip = await resolveSafeTestTarget(host, port);
  } catch (err) {
    result.status = 'BLOCKED';
    result.error = err instanceof Error ? err.message : 'Destino não permitido.';
    return result;
  }
  result.resolvedIp = ip;

  return new Promise<TcpResult>((resolve) => {
    const started = process.hrtime.bigint();
    const sock = net.connect({ host: ip, port });
    let settled = false;
    const finish = (patch: Partial<TcpResult>) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve({ ...result, ...patch });
    };
    sock.setTimeout(timeoutMs);
    sock.once('timeout', () => finish({ status: 'TIMEOUT', error: `Timeout (${timeoutMs / 1000}s excedido)` }));
    sock.once('error', (err: NodeJS.ErrnoException) => {
      if (err.code === 'ECONNREFUSED') finish({ status: 'CLOSED', error: 'Conexão recusada' });
      else if (err.code === 'EHOSTUNREACH' || err.code === 'ENETUNREACH') finish({ status: 'CLOSED', error: 'Host ou rede inacessível' });
      else finish({ status: 'ERROR', error: err.message });
    });
    sock.once('connect', () => {
      const latencyMs = Math.round((Number(process.hrtime.bigint() - started) / 1e6) * 100) / 100;
      const base: Partial<TcpResult> = { status: 'OPEN', open: true, latencyMs };
      sock.setTimeout(0);
      // Banner (estilo telnet): espera pouco por alguma coisa que o serviço envie sozinho
      const wait = checkSsl ? 0 : 600;
      let banner = '';
      const done = () => {
        if (checkSsl) {
          const secure = tls.connect({ socket: sock, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false }, () => {
            const c = secure.getCipher();
            const proto = secure.getProtocol();
            finish({ ...base, sslInfo: c ? `SSL OK (${proto ?? ''} ${c.name})`.replace('  ', ' ') : 'SSL OK' });
          });
          secure.setTimeout(timeoutMs, () => finish({ ...base, sslInfo: 'SSL Erro: timeout no handshake' }));
          secure.once('error', (e) => finish({ ...base, sslInfo: `SSL Erro: ${e.message}` }));
        } else {
          finish({ ...base, banner: banner.trim().slice(0, 200) });
        }
      };
      if (wait === 0) {
        done();
        return;
      }
      sock.once('data', (d) => {
        banner = d.toString('utf8');
      });
      setTimeout(done, wait).unref?.();
    });
  });
}

// ---------------------------------------------------------------------------
// Ping ICMP (usa o binário do sistema: sem shell, só argumentos)
// ---------------------------------------------------------------------------

export async function pingHost(host: string, timeoutMs: number): Promise<PingResult> {
  const result: PingResult = { host, success: false, rttMs: null, error: null };
  let ip: string;
  try {
    ip = await resolveSafeTestTarget(host, 0);
  } catch (err) {
    result.error = err instanceof Error ? err.message : 'Destino não permitido.';
    return result;
  }
  const secs = Math.max(1, Math.ceil(timeoutMs / 1000));
  const platform = os.platform();
  const v6 = net.isIPv6(ip);
  const args =
    platform === 'win32'
      ? ['-n', '1', '-w', String(secs * 1000), ip]
      : platform === 'darwin'
        ? v6
          ? ['-c', '1', ip]
          : ['-c', '1', '-t', String(secs), ip]
        : ['-c', '1', '-W', String(secs), ip];
  const cmd = v6 && platform !== 'win32' ? 'ping6' : 'ping';
  return new Promise<PingResult>((resolve) => {
    execFile(cmd, args, { timeout: timeoutMs + 1500 }, (err, stdout, stderr) => {
      if (err) {
        const e = err as NodeJS.ErrnoException & { killed?: boolean };
        if (e.code === 'ENOENT') result.error = 'O comando ping não está disponível neste servidor.';
        else if (e.killed) result.error = `Ping timeout (${secs}s excedido)`;
        else if (/permission|operation not permitted/i.test(`${stderr}${e.message}`)) result.error = 'Sem permissão para ICMP neste contêiner.';
        else result.error = 'Sem resposta (perda de pacotes de 100%)';
        resolve(result);
        return;
      }
      result.success = true;
      const m = /time[=<]\s*([\d.]+)\s*ms/i.exec(stdout) ?? /=\s*[\d.]+\/([\d.]+)\//.exec(stdout);
      if (m) result.rttMs = Math.round(Number(m[1]) * 100) / 100;
      resolve(result);
    });
  });
}

// ---------------------------------------------------------------------------
// WHOIS: RDAP (estruturado) + WHOIS clássico (texto)
// ---------------------------------------------------------------------------

type Rdap = NonNullable<WhoisResult['rdap']>;

const RIR_HOST = /(^|\.)(arin\.net|ripe\.net|apnic\.net|lacnic\.net|afrinic\.net)$/i;

interface RdapEntity {
  roles?: string[];
  handle?: string;
  vcardArray?: [string, Array<[string, unknown, string, unknown]>];
  entities?: RdapEntity[];
}

function vcardField(e: RdapEntity, field: string): string | null {
  const row = e.vcardArray?.[1]?.find((r) => r[0] === field);
  const v = row?.[3];
  return typeof v === 'string' && v.trim() ? v.trim() : null;
}

function flattenEntities(list: RdapEntity[] | undefined, out: RdapEntity[] = []): RdapEntity[] {
  for (const e of list ?? []) {
    out.push(e);
    flattenEntities(e.entities, out);
  }
  return out;
}

/** Converte a resposta RDAP (RFC 9083) no que a tela mostra. Pura, para poder testar. */
export function parseRdap(json: Record<string, unknown>, source: string): Rdap {
  const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null);
  const events = (json.events as Array<{ eventAction?: string; eventDate?: string }> | undefined) ?? [];
  const eventDate = (action: string) => str(events.find((e) => e.eventAction === action)?.eventDate);
  const entities = flattenEntities(json.entities as RdapEntity[] | undefined);
  const contacts: WhoisContact[] = [];
  const seen = new Set<string>();
  for (const e of entities) {
    const name = vcardField(e, 'fn') ?? vcardField(e, 'org');
    const email = vcardField(e, 'email');
    for (const role of e.roles ?? []) {
      if (!name && !email) continue;
      const key = `${role}|${name}|${email}`;
      if (seen.has(key)) continue;
      seen.add(key);
      contacts.push({ role, name, email });
    }
  }
  const registrant = entities.find((e) => e.roles?.includes('registrant'));
  const cidrs = ((json.cidr0_cidrs as Array<{ v4prefix?: string; v6prefix?: string; length?: number }> | undefined) ?? [])
    .map((c) => `${c.v4prefix ?? c.v6prefix ?? ''}/${c.length ?? ''}`)
    .filter((c) => !c.startsWith('/'));
  const start = str(json.startAddress);
  const end = str(json.endAddress);
  const remarks = ((json.remarks as Array<{ description?: string[] }> | undefined) ?? [])
    .flatMap((r) => r.description ?? [])
    .map((d) => d.trim())
    .filter(Boolean)
    .slice(0, 6);
  return {
    source,
    handle: str(json.handle),
    name: str(json.name),
    type: str(json.type),
    range: start && end ? `${start} – ${end}` : null,
    cidr: cidrs,
    country: str(json.country),
    status: Array.isArray(json.status) ? (json.status as unknown[]).filter((x): x is string => typeof x === 'string') : [],
    registeredAt: eventDate('registration'),
    changedAt: eventDate('last changed'),
    organization: registrant ? (vcardField(registrant, 'fn') ?? vcardField(registrant, 'org')) : null,
    remarks,
    contacts: contacts.slice(0, 8),
  };
}

export async function lookupRdap(ip: string): Promise<Rdap> {
  let url = `https://rdap.arin.net/registry/ip/${encodeURIComponent(ip)}`;
  for (let hop = 0; hop < 4; hop += 1) {
    const res = await fetch(url, { redirect: 'manual', headers: { Accept: 'application/rdap+json, application/json' }, signal: AbortSignal.timeout(7000) });
    if (res.status >= 300 && res.status < 400) {
      const next = res.headers.get('location');
      if (!next) throw new Error('Redirecionamento RDAP sem destino.');
      const target = new URL(next, url);
      if (target.protocol !== 'https:' || !RIR_HOST.test(target.hostname)) throw new Error('Redirecionamento RDAP para um servidor não reconhecido.');
      url = target.toString();
      continue;
    }
    if (!res.ok) throw new Error(`RDAP respondeu HTTP ${res.status}.`);
    const json = (await res.json()) as Record<string, unknown>;
    return parseRdap(json, new URL(url).hostname);
  }
  throw new Error('RDAP: redirecionamentos demais.');
}

function whoisQuery(server: string, query: string, timeoutMs = 6000): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: server, port: 43 });
    let data = '';
    sock.setTimeout(timeoutMs, () => {
      sock.destroy();
      reject(new Error('WHOIS: tempo esgotado.'));
    });
    sock.on('error', reject);
    sock.on('data', (d) => {
      data += d.toString('utf8');
      if (data.length > 64_000) sock.destroy();
    });
    sock.on('close', () => resolve(data.slice(0, 64_000)));
    sock.on('connect', () => sock.write(`${query}\r\n`));
  });
}

/** WHOIS clássico: pergunta ao IANA qual registro cuida do IP e consulta esse servidor. */
export async function lookupRawWhois(ip: string): Promise<{ server: string; text: string }> {
  const iana = await whoisQuery('whois.iana.org', ip);
  const refer = /^(?:refer|whois):\s*(\S+)/im.exec(iana)?.[1]?.toLowerCase();
  if (!refer || !/^whois\.[a-z0-9.-]+$/.test(refer) || !RIR_HOST.test(refer.replace(/^whois\./, ''))) {
    return { server: 'whois.iana.org', text: iana.trim() };
  }
  // ARIN aceita o prefixo "n + " para devolver só a rede
  const q = refer === 'whois.arin.net' ? `n + ${ip}` : ip;
  const text = await whoisQuery(refer, q);
  return { server: refer, text: text.trim() };
}

export function reverseDns(ip: string, timeoutMs = 2000): Promise<string | null> {
  return Promise.race([
    dns.promises.reverse(ip).then((r) => r[0] ?? null),
    new Promise<null>((resolve) => setTimeout(() => resolve(null), timeoutMs).unref?.()),
  ]).catch(() => null);
}
