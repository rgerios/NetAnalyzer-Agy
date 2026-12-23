import snmp from 'net-snmp';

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

// SONICWALL-FIREWALL-IP-STATISTICS-MIB (sonicwallFwStats)
const FW = '1.3.6.1.4.1.8741.1.3.1';
const SCALARS = [`${FW}.1.0`, `${FW}.2.0`, `${FW}.3.0`, `${FW}.4.0`];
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

export async function readSonicWallSnmp(params: SnmpParams): Promise<SnmpReading> {
  const session = openSession(params);
  // Sem ouvinte, um erro de socket derrubaria o processo
  let socketError: Error | null = null;
  session.on('error', (err: unknown) => {
    socketError = err instanceof Error ? err : new Error(String(err));
  });

  const get = (oids: string[]) =>
    new Promise<Array<number | null>>((resolve, reject) => {
      session.get(oids, (err, varbinds) => {
        if (err) reject(err);
        else resolve((varbinds ?? []).map((v) => (snmp.isVarbindError(v) ? null : toNumber(v.value))));
      });
    });
  const column = (oid: string) =>
    new Promise<Map<string, unknown>>((resolve, reject) => {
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
    const [maxConn, conn, cpu, ram] = await get(SCALARS);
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
        name: normalizeIfName(String(rawName)),
        up: toNumber(oper.get(index)) !== 2,
        speedMbps: toNumber(high.get(index)) ?? Math.round((toNumber(low.get(index)) ?? 0) / 1e6),
        rxBytes,
        txBytes,
        wraps,
      });
    }
    const pct = (v: number | null) => (v === null ? null : Math.min(100, Math.max(0, v)));
    return {
      atMs,
      cpuPercent: pct(cpu ?? null),
      memoryPercent: pct(ram ?? null),
      activeConnections: conn ?? null,
      maxConnections: maxConn ?? null,
      interfaces,
    };
  } catch (err) {
    throw new Error(describeSnmpError(socketError ?? err));
  } finally {
    session.close();
  }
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
