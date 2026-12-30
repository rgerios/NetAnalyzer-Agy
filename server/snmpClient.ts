import snmp from 'net-snmp';
import type { DeviceHealth, SdwanLinkHealth, VpnTunnelStatus } from './types.ts';

export interface SnmpParams {
  host: string;
  port: number;
  version: '2c' | '3';
  community?: string;
  user?: string;
  level?: 'authNoPriv' | 'authPriv';
  authProtocol?: 'sha' | 'sha256' | 'md5';
  authKey?: string;
  privProtocol?: 'aes' | 'des';
  privKey?: string;
}

export interface SnmpInterface {
  name: string;
  up: boolean;
  speedMbps: number;
  rxBytes: number;
  txBytes: number;
  /** Contador de 32 bits: volta a zero a cada 4 GB. */
  wraps: boolean;
}

export interface SnmpReading {
  atMs: number;
  cpuPercent: number | null;
  memoryPercent: number | null;
  activeConnections: number | null;
  maxConnections: number | null;
  interfaces: SnmpInterface[];
}

/** O que só o FortiGate traz por SNMP, além do básico. */
export interface FortiGateSnmpExtras {
  /** Nulo quando a tabela não respondeu: mantém o que já se sabia. */
  vpns: VpnTunnelStatus[] | null;
  health: DeviceHealth;
  uptimeSeconds: number | null;
}

// SONICWALL-FIREWALL-IP-STATISTICS-MIB (sonicwallFwStats)
const FW = '1.3.6.1.4.1.8741.1.3.1';
const SCALARS = [`${FW}.1.0`, `${FW}.2.0`, `${FW}.3.0`, `${FW}.4.0`];
// FORTINET-FORTIGATE-MIB (fnFortiGateMib)
const FGT = '1.3.6.1.4.1.12356.101';
const FGT_SYS = `${FGT}.4.1`;
/** Mesma ordem de SCALARS; o FortiGate não informa o máximo de sessões. */
const FGT_SCALARS = [`${FGT_SYS}.8.0`, `${FGT_SYS}.3.0`, `${FGT_SYS}.4.0`];
const FGT_SYS_EXTRAS = [`${FGT_SYS}.6.0`, `${FGT_SYS}.7.0`, `${FGT_SYS}.11.0`, `${FGT_SYS}.20.0`, `${FGT}.13.1.1.0`];
const FGT_SENSOR = `${FGT}.4.3.2.1`;
const FGT_SDWAN = `${FGT}.4.9.2.1`;
const FGT_TUNNEL = `${FGT}.12.2.2.1`;
const FGT_SSL_USERS = `${FGT}.12.2.3.1.2`;
const FGT_HA = `${FGT}.13.2.1.1`;
// IF-MIB
const IF_DESCR = '1.3.6.1.2.1.2.2.1.2';
const IF_SPEED = '1.3.6.1.2.1.2.2.1.5';
const IF_OPER = '1.3.6.1.2.1.2.2.1.8';
const IF_IN = '1.3.6.1.2.1.2.2.1.10';
const IF_OUT = '1.3.6.1.2.1.2.2.1.16';
const IF_NAME = '1.3.6.1.2.1.31.1.1.1.1';
const IF_HC_IN = '1.3.6.1.2.1.31.1.1.1.6';
const IF_HC_OUT = '1.3.6.1.2.1.31.1.1.1.10';
const IF_HIGH_SPEED = '1.3.6.1.2.1.31.1.1.1.15';

function toNumber(value: unknown): number | null {
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'bigint') return Number(value);
  // Counter64 chega como bytes
  if (Buffer.isBuffer(value)) return value.length === 0 ? null : Number(BigInt(`0x${value.toString('hex')}`));
  return null;
}

/** "X24-V109", "X24:V109 (LAN)" → "X24:V109", como a API do SonicWall nomeia. */
export function normalizeIfName(raw: string): string {
  const m = /\b(X\d+|U\d+|MGMT)(?:\s*[:\-.]\s*V(\d+))?(?!\w)/i.exec(raw);
  return m ? `${m[1].toUpperCase()}${m[2] ? `:V${m[2]}` : ''}` : raw.trim();
}

function openSession(p: SnmpParams) {
  const common = { port: p.port, retries: 1, timeout: 3000 };
  if (p.version === '2c') {
    return snmp.createSession(p.host, p.community ?? '', { ...common, version: snmp.Version2c });
  }
  const auth = { sha: snmp.AuthProtocols.sha, sha256: snmp.AuthProtocols.sha256, md5: snmp.AuthProtocols.md5 };
  const user = {
    name: p.user ?? '',
    level: p.level === 'authNoPriv' ? snmp.SecurityLevel.authNoPriv : snmp.SecurityLevel.authPriv,
    authProtocol: auth[p.authProtocol ?? 'sha'],
    authKey: p.authKey ?? '',
    privProtocol: p.privProtocol === 'des' ? snmp.PrivProtocols.des : snmp.PrivProtocols.aes,
    privKey: p.privKey ?? '',
  };
  return snmp.createV3Session(p.host, user, { ...common, version: snmp.Version3 });
}

type Getter = (oids: string[]) => Promise<Array<number | null>>;
type Column = (oid: string) => Promise<Map<string, unknown>>;

async function withSession<T>(params: SnmpParams, read: (get: Getter, column: Column) => Promise<T>): Promise<T> {
  const session = openSession(params);
  // Sem ouvinte, um erro de socket derrubaria o processo
  let socketError: Error | null = null;
  session.on('error', (err: unknown) => {
    socketError = err instanceof Error ? err : new Error(String(err));
  });

  const get: Getter = (oids) =>
    new Promise((resolve, reject) => {
      session.get(oids, (err, varbinds) => {
        if (err) reject(err);
        else resolve((varbinds ?? []).map((v) => (snmp.isVarbindError(v) ? null : toNumber(v.value))));
      });
    });
  const column: Column = (oid) =>
    new Promise((resolve, reject) => {
      const out = new Map<string, unknown>();
      session.subtree(
        oid,
        20,
        (varbinds) => {
          for (const v of varbinds as Array<{ oid: string; value: unknown }>) {
            if (!snmp.isVarbindError(v as never)) out.set(v.oid.slice(oid.length + 1), v.value);
          }
        },
        (err) => (err ? reject(err) : resolve(out))
      );
    });

  try {
    return await read(get, column);
  } catch (err) {
    throw new Error(describeSnmpError(socketError ?? err));
  } finally {
    session.close();
  }
}

async function readInterfaces(column: Column, nameOf: (raw: string) => string): Promise<{ atMs: number; interfaces: SnmpInterface[] }> {
  let [names, rx, tx] = await Promise.all([column(IF_NAME), column(IF_HC_IN), column(IF_HC_OUT)]);
  const atMs = Date.now();
  const wraps = rx.size === 0;
  if (wraps) [rx, tx] = await Promise.all([column(IF_IN), column(IF_OUT)]);
  const [oper, high] = await Promise.all([column(IF_OPER), column(IF_HIGH_SPEED)]);
  if (names.size === 0) names = await column(IF_DESCR);
  const low = high.size === 0 ? await column(IF_SPEED) : new Map<string, unknown>();

  const interfaces: SnmpInterface[] = [];
  for (const [index, rawName] of names) {
    const rxBytes = toNumber(rx.get(index));
    const txBytes = toNumber(tx.get(index));
    if (rxBytes === null || txBytes === null) continue;
    interfaces.push({
      name: nameOf(String(rawName)),
      up: toNumber(oper.get(index)) !== 2,
      speedMbps: toNumber(high.get(index)) ?? Math.round((toNumber(low.get(index)) ?? 0) / 1e6),
      rxBytes,
      txBytes,
      wraps,
    });
  }
  return { atMs, interfaces };
}

const pct = (v: number | null | undefined) => (v === null || v === undefined ? null : Math.min(100, Math.max(0, v)));

export async function readSonicWallSnmp(params: SnmpParams): Promise<SnmpReading> {
  return withSession(params, async (get, column) => {
    const [maxConn, conn, cpu, ram] = await get(SCALARS);
    return {
      ...(await readInterfaces(column, normalizeIfName)),
      cpuPercent: pct(cpu),
      memoryPercent: pct(ram),
      activeConnections: conn ?? null,
      maxConnections: maxConn ?? null,
    };
  });
}

/** Número dentro de um texto ("12.345", "0.000%"), como o FortiGate manda latência e perda. */
function textNumber(value: unknown): number | null {
  const n = Number.parseFloat(String(value ?? ''));
  return Number.isFinite(n) ? n : null;
}

async function readFortiGateExtras(get: Getter, column: Column): Promise<FortiGateSnmpExtras> {
  // Tabela que o modelo não tem não pode derrubar a leitura
  const optional = (oid: string) => column(oid).catch(() => null);
  const table = async (base: string, cols: number[]) => {
    const out: Array<Map<string, unknown>> = [];
    for (const c of cols) {
      const col = await optional(`${base}.${c}`);
      if (col === null) return null;
      out.push(col);
      // Primeira coluna vazia: a tabela não existe
      if (col.size === 0 && out.length === 1) return cols.map(() => new Map<string, unknown>());
    }
    return out;
  };
  const text = (v: unknown) => String(v ?? '').trim();

  const [diskUsed, diskTotal, sessionRate, uptime, haMode] = await get(FGT_SYS_EXTRAS).catch(() => []);
  const tunnels = await table(FGT_TUNNEL, [2, 4, 18, 19, 20]);
  const sslUsers = await optional(FGT_SSL_USERS);
  const sensors = await table(FGT_SENSOR, [2, 3, 4]);
  const links = await table(FGT_SDWAN, [2, 4, 5, 6, 9, 14]);
  const members = haMode && haMode > 1 ? await table(FGT_HA, [2, 11, 12]) : null;

  let vpns: VpnTunnelStatus[] | null = null;
  if (tunnels) {
    // Uma linha por seletor (fase 2): junta pela fase 1, como a API mostra
    const byName = new Map<string, VpnTunnelStatus>();
    const [names, peers, rx, tx, status] = tunnels;
    for (const [index, raw] of names) {
      const name = text(raw) || 'IPsec Tunnel';
      const up = toNumber(status.get(index)) === 2;
      const t = byName.get(name) ?? { name, type: 'ipsec', peer: text(peers.get(index)) || '-', status: 'down', rxBytes: 0, txBytes: 0 };
      if (up) t.status = 'up';
      t.rxBytes += toNumber(rx.get(index)) ?? 0;
      t.txBytes += toNumber(tx.get(index)) ?? 0;
      byName.set(name, t);
    }
    vpns = [...byName.values()];
    const users = [...(sslUsers?.values() ?? [])].reduce<number>((n, v) => n + (toNumber(v) ?? 0), 0);
    if (users > 0) vpns.push({ name: 'SSL VPN', type: 'sslvpn', peer: '-', status: 'up', rxBytes: 0, txBytes: 0, activeUsers: users });
  }

  const sdwan: SdwanLinkHealth[] = links
    ? [...links[0]].map(([index, check]) => ({
        check: text(check),
        iface: text(links[5].get(index)) || '-',
        alive: toNumber(links[1].get(index)) === 0,
        latencyMs: textNumber(links[2].get(index)),
        jitterMs: textNumber(links[3].get(index)),
        lossPercent: textNumber(links[4].get(index)),
      }))
    : [];

  return {
    vpns,
    uptimeSeconds: uptime ? Math.round(uptime / 100) : null,
    health: {
      at: new Date().toISOString(),
      diskPercent: diskTotal ? pct(Math.round(((diskUsed ?? 0) / diskTotal) * 100)) : null,
      sessionRate: sessionRate ?? null,
      ha:
        haMode && haMode > 1
          ? {
              mode: haMode === 2 ? 'a-a' : 'a-p',
              members: members
                ? [...members[0]].map(([index, serial]) => {
                    const sync = toNumber(members[2].get(index));
                    return { name: text(members[1].get(index)) || text(serial), inSync: sync === null ? null : sync === 1 };
                  })
                : [],
            }
          : null,
      sdwan,
      sensors: sensors
        ? [...sensors[0]].map(([index, name]) => ({
            name: text(name),
            value: text(sensors[1].get(index)),
            alarm: toNumber(sensors[2].get(index)) === 1,
          }))
        : [],
    },
  };
}

/** `withExtras`: VPNs, SD-WAN, HA, disco e sensores mudam devagar e não precisam vir em toda leitura. */
export async function readFortiGateSnmp(
  params: SnmpParams,
  withExtras: boolean
): Promise<SnmpReading & { extras: FortiGateSnmpExtras | null }> {
  return withSession(params, async (get, column) => {
    const [conn, cpu, mem] = await get(FGT_SCALARS);
    const reading = {
      ...(await readInterfaces(column, (raw) => raw.trim())),
      cpuPercent: pct(cpu),
      memoryPercent: pct(mem),
      activeConnections: conn ?? null,
      maxConnections: null,
    };
    return { ...reading, extras: withExtras ? await readFortiGateExtras(get, column) : null };
  });
}

export function describeSnmpError(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err);
  if (/timed? ?out/i.test(msg)) {
    return 'O firewall não respondeu por SNMP. Confira se o SNMP está habilitado, se está liberado na interface ou VPN por onde este servidor chega, a porta e a credencial (com credencial errada o firewall também pode ficar em silêncio).';
  }
  if (/unknown user|wrong digest|decrypt|authentication|security/i.test(msg)) {
    return `O firewall recusou a credencial SNMP (${msg}). Confira usuário, protocolos e senhas.`;
  }
  return `Falha no SNMP: ${msg}`;
}
