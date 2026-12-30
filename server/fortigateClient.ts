import http from 'node:http';
import https from 'node:https';
import {
  asRecord,
  formatUptimeSeconds,
  getTransportAgent,
  pickNumber as pickNum,
  pickString as pickStr,
} from './clientUtils.ts';
import type { CollectedSection } from './configSnapshot.ts';
import { FORTIGATE_SECTIONS } from './configSnapshot.ts';
import { UNKNOWN_TARGET } from './parsers.ts';
import type { SnmpInterface } from './snmpClient.ts';
import type {
  DeviceHealth,
  FirewallRule,
  InterfaceTelemetry,
  NatPolicy,
  SecurityServiceLicense,
  TelemetrySnapshot,
  SdwanLinkHealth,
  VpnTunnelStatus,
} from './types.ts';

export interface FortiOsConnectParams {
  host: string;
  port: number;
  protocol: 'https' | 'http';
  token: string;
  vdom?: string;
  ignoreTlsErrors: boolean;
}

export interface FortiOsAuditResult {
  rules: FirewallRule[];
  /** Falso quando a leitura das políticas falhou: quem chama deve manter a lista anterior. */
  rulesOk: boolean;
  nats: NatPolicy[];
  /** Prefixos de id (VIP-, POOL-, SNAT-) cuja leitura falhou: quem chama mantém os itens anteriores. */
  natsFailed: string[];
  model: string;
  firmware: string;
  serialNumber: string;
  uptimeFormatted?: string;
  uptimeSeconds?: number;
  cpuPercent?: number | null;
  memoryPercent?: number | null;
  activeConnections?: number | null;
  maxConnections?: number | null;
  haRole?: string;
  telemetry: TelemetrySnapshot;
}

function asArray(val: unknown): Array<Record<string, unknown>> {
  if (Array.isArray(val)) {
    return val.filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'));
  }
  const rec = asRecord(val);
  if (Array.isArray(rec.results)) {
    return rec.results.filter((item): item is Record<string, unknown> =>
      Boolean(item && typeof item === 'object')
    );
  }
  return [];
}

/** Nomes de uma lista do FortiOS ([{ name }]). Vazio quando o campo não veio. */
function namesOf(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    return raw
      .map((item) => (typeof item === 'string' ? item : pickStr(asRecord(item), ['name', 'interface-name', 'range', 'q_origin_key'])))
      .filter(Boolean);
  }
  return typeof raw === 'string' && raw.trim() ? [raw.trim()] : [];
}

const isAll = (name: string) => /^(all|any|all6)$/i.test(name);

/** "all" do FortiOS vira "Any", a palavra que o resto do sistema usa para "qualquer". */
function joinNames(raw: unknown): string {
  const names = namesOf(raw);
  if (names.length === 0) return UNKNOWN_TARGET;
  return names.some(isAll) ? 'Any' : names.join(', ');
}

/** Origem ou destino de uma política: IPv4, IPv6 ou Internet Service, com a negação. */
function policyTarget(p: Record<string, unknown>, side: 'src' | 'dst'): string {
  const isdb = side === 'dst' ? 'internet-service' : 'internet-service-src';
  const v4 = namesOf(p[`${side}addr`]);
  const v6 = namesOf(p[`${side}addr6`]);
  let text: string;
  if (pickStr(p, [isdb]) === 'enable') {
    const names = [`${isdb}-name`, `${isdb}-group`, `${isdb}-custom`, `${isdb}-custom-group`].flatMap((k) => namesOf(p[k]));
    text = names.length > 0 ? `Internet Service: ${names.join(', ')}` : UNKNOWN_TARGET;
  } else {
    text = joinNames(v4.length > 0 ? v4 : v6);
  }
  return pickStr(p, [`${side}addr-negate`]) === 'enable' ? `exceto ${text}` : text;
}

/** Restrições que fazem a política não valer para todo o tráfego. */
function policyConditions(p: Record<string, unknown>): string | undefined {
  const parts: string[] = [];
  const who = [...namesOf(p.groups), ...namesOf(p.users), ...namesOf(p['fsso-groups'])];
  if (who.length > 0) parts.push(`usuários: ${who.join(', ')}`);
  const schedule = pickStr(p, ['schedule']);
  if (schedule && schedule !== 'always') parts.push(`horário: ${schedule}`);
  if (pickStr(p, ['service-negate']) === 'enable') parts.push('serviço negado');
  return parts.length > 0 ? parts.join('; ') : undefined;
}

async function requestFortiOs(
  baseUrl: string,
  pathWithQuery: string,
  token: string,
  ignoreTlsErrors: boolean,
  timeoutMs = 10000
): Promise<{ status: number; data: unknown }> {
  const url = new URL(pathWithQuery, baseUrl);
  const isHttps = url.protocol === 'https:';
  const transport = isHttps ? https : http;
  const agent = getTransportAgent(isHttps, ignoreTlsErrors);

  return new Promise((resolve, reject) => {
    const req = transport.request(
      url,
      {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          Authorization: `Bearer ${token}`,
        },
        agent,
        timeout: timeoutMs,
      },
      (res) => {
        let raw = '';
        res.on('data', (chunk) => {
          raw += chunk.toString();
        });
        res.on('end', () => {
          let parsed: unknown = raw;
          try {
            parsed = raw ? JSON.parse(raw) : {};
          } catch {
            // Keep raw response if not JSON
          }
          resolve({ status: res.statusCode || 500, data: parsed });
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Timeout ao conectar no FortiGate ${url.hostname}:${url.port} (${Math.round(timeoutMs / 1000)}s)`));
    });
    req.on('error', reject);
    req.end();
  });
}

type Reply = { status: number; data: unknown };

/** Consultas GET a um FortiGate, já com VDOM e token. Falha de rede vira status 0. */
function connectFortiOs(params: FortiOsConnectParams) {
  const cleanHost = params.host.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
  const baseUrl = `${params.protocol}://${cleanHost}:${params.port}`;
  const vdom = (params.vdom || 'root').trim() || 'root';
  const get = (path: string, query = '', timeoutMs?: number): Promise<Reply> =>
    requestFortiOs(
      baseUrl,
      `/api/v2/${path}?vdom=${encodeURIComponent(vdom)}${query ? `&${query}` : ''}`,
      params.token,
      params.ignoreTlsErrors,
      timeoutMs
    );
  const tryGet = (path: string, query = '', timeoutMs?: number): Promise<Reply> =>
    get(path, query, timeoutMs).catch(() => ({ status: 0, data: null }));
  return { get, tryGet };
}

const isOk = (r: Reply) => r.status >= 200 && r.status < 400;
const resultsOf = (r: Reply) => (isOk(r) ? asRecord(asRecord(r.data).results) : {});
const listOf = (r: Reply) => (isOk(r) ? asArray(r.data) : []);

const IFACE_QUERY = 'include_vlan=true&include_aggregate=true';
/** Interfaces internas do FortiOS, que não são links. */
const isInternalIface = (name: string) => /^(ssl|naf|l2t)\./i.test(name) || name === 'modem';

function readUsage(r: Reply) {
  const rec = resultsOf(r);
  const current = (key: string) => {
    const first = asArray(rec[key])[0];
    return (first ? pickNum(first, ['current', 'value']) : null) ?? pickNum(rec, [key]);
  };
  return {
    cpuPercent: current('cpu'),
    memoryPercent: current('mem'),
    activeConnections: current('session'),
    diskPercent: current('disk'),
    sessionRate: current('setuprate'),
  };
}

function readIfaceEntries(r: Reply): Array<[string, Record<string, unknown>]> {
  return Object.entries(resultsOf(r))
    .map(([key, raw]): [string, Record<string, unknown>] => [pickStr(asRecord(raw), ['name']) || key, asRecord(raw)])
    .filter(([name, rec]) => Object.keys(rec).length > 0 && !isInternalIface(name));
}

const linkIsUp = (rec: Record<string, unknown>) => rec.link === true || pickStr(rec, ['link']).toLowerCase() === 'up';

function readVpns(ipsec: Reply, ssl: Reply): VpnTunnelStatus[] {
  const vpns = listOf(ipsec).map((tun): VpnTunnelStatus => {
    const proxies = asArray(tun.proxyid);
    return {
      name: pickStr(tun, ['name', 'tun_id']) || 'IPsec Tunnel',
      type: 'ipsec',
      peer: pickStr(tun, ['rgwy']) || '-',
      // Basta um seletor de pé para o túnel passar tráfego
      status: proxies.some((p) => pickStr(p, ['status']).toLowerCase() === 'up') ? 'up' : 'down',
      rxBytes: pickNum(tun, ['incoming_bytes']) ?? 0,
      txBytes: pickNum(tun, ['outgoing_bytes']) ?? 0,
    };
  });
  const users = listOf(ssl);
  if (users.length > 0) {
    vpns.push({ name: 'SSL VPN', type: 'sslvpn', peer: '-', status: 'up', rxBytes: 0, txBytes: 0, activeUsers: users.length });
  }
  return vpns;
}

function readSdwan(r: Reply): SdwanLinkHealth[] {
  const out: SdwanLinkHealth[] = [];
  for (const [check, members] of Object.entries(resultsOf(r))) {
    for (const [iface, raw] of Object.entries(asRecord(members))) {
      const rec = asRecord(raw);
      const status = pickStr(rec, ['status']).toLowerCase();
      if (!status) continue;
      out.push({
        check,
        iface,
        alive: status === 'up' || status === 'alive',
        latencyMs: pickNum(rec, ['latency']),
        jitterMs: pickNum(rec, ['jitter']),
        lossPercent: pickNum(rec, ['packet_loss']),
      });
    }
  }
  return out;
}

function readSensors(r: Reply): DeviceHealth['sensors'] {
  return listOf(r).flatMap((s) => {
    const name = pickStr(s, ['name']);
    const value = pickNum(s, ['value']);
    if (!name || value === null) return [];
    const unit = { temperature: ' °C', fan: ' RPM', voltage: ' V' }[pickStr(s, ['type']).toLowerCase()] ?? '';
    return [{ name, value: `${value}${unit}`, alarm: s.alarm === true }];
  });
}

export interface FortiOsLiveReading {
  atMs: number;
  cpuPercent: number | null;
  memoryPercent: number | null;
  activeConnections: number | null;
  maxConnections: number | null;
  interfaces: SnmpInterface[];
  /** Nulo quando a consulta falhou: mantém o que já se sabia. */
  vpns: VpnTunnelStatus[] | null;
  sdwan: SdwanLinkHealth[] | null;
  diskPercent: number | null;
  sessionRate: number | null;
}

/** Leitura leve, a cada minuto: recursos, contadores das interfaces, VPNs e SD-WAN. */
export async function fetchFortiOsLive(params: FortiOsConnectParams): Promise<FortiOsLiveReading> {
  const { get, tryGet } = connectFortiOs(params);
  const ifaceRes = await get('monitor/system/interface', IFACE_QUERY);
  const atMs = Date.now();
  if (!isOk(ifaceRes)) throw new Error(`o FortiGate não entregou os contadores das interfaces (HTTP ${ifaceRes.status})`);
  const [usageRes, ipsecRes, sslRes, sdwanRes] = await Promise.all([
    tryGet('monitor/system/resource/usage'),
    tryGet('monitor/vpn/ipsec'),
    tryGet('monitor/vpn/ssl'),
    tryGet('monitor/virtual-wan/health-check'),
  ]);
  const usage = readUsage(usageRes);
  return {
    atMs,
    ...usage,
    maxConnections: null,
    interfaces: readIfaceEntries(ifaceRes).map(([name, rec]) => ({
      name,
      up: linkIsUp(rec),
      speedMbps: pickNum(rec, ['speed']) ?? 0,
      rxBytes: pickNum(rec, ['rx_bytes']) ?? 0,
      txBytes: pickNum(rec, ['tx_bytes']) ?? 0,
      wraps: false,
    })),
    vpns: isOk(ipsecRes) ? readVpns(ipsecRes, sslRes) : null,
    sdwan: isOk(sdwanRes) ? readSdwan(sdwanRes) : null,
  };
}

/** O FortiOS devolve [{ name, q_origin_key }]; guarda só o que é configuração, em forma curta. */
function tidyConfig(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((v) => {
      const t = tidyConfig(v);
      const keys = Object.keys(asRecord(t));
      return keys.length === 1 && keys[0] === 'name' ? asRecord(t).name : t;
    });
  }
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value)
        .filter(([k]) => !/^q_/.test(k) && !/^(gui-dashboard|gui-|login-time|last-login)/.test(k))
        .map(([k, v]) => [k, tidyConfig(v)])
    );
  }
  // Valor cifrado muda a cada leitura
  return typeof value === 'string' && /^ENC\b/.test(value) ? '[removido]' : value;
}

/** Lê a configuração por categoria, uma chamada por vez, para o snapshot diário. Só faz GET. */
export async function fetchFortiOsConfig(params: FortiOsConnectParams): Promise<CollectedSection[]> {
  const { tryGet } = connectFortiOs(params);
  const out: CollectedSection[] = [];
  for (const def of FORTIGATE_SECTIONS) {
    const items: Array<Record<string, unknown>> = [];
    let status: CollectedSection['status'] = 'unavailable';
    let parts = '';
    for (const [path] of def.sources) {
      let res = await tryGet(`cmdb/${path}`, '', 30_000);
      if (res.status === 0 || res.status >= 500) res = await tryGet(`cmdb/${path}`, '', 30_000);
      if (res.status === 401) throw new Error('token recusado (401)');
      const raw = asRecord(res.data).results;
      if (isOk(res) && raw && typeof raw === 'object') {
        // Objeto único (SD-WAN) vira uma lista de um item
        const list = Array.isArray(raw) ? asArray(raw) : [{ name: def.label, ...asRecord(raw) }];
        items.push(...list.map((i) => asRecord(tidyConfig(i))));
        if (status !== 'error') status = 'ok';
        parts += '1';
        continue;
      }
      // 403 = perfil do token sem acesso; 400/404/405 = não existe nesta versão ou modo
      if (![400, 403, 404, 405].includes(res.status)) status = 'error';
      parts += '0';
    }
    // Lista parcial pareceria exclusão no dia seguinte: ou vem inteira, ou não vale
    out.push({ key: def.key, status, items: status === 'ok' ? items : [], parts });
  }
  if (out.find((s) => s.key === 'access_rules')?.status !== 'ok') {
    throw new Error('o firewall não entregou as políticas; snapshot não gravado');
  }
  return out;
}

const DAY_MS = 86_400_000;

/** Data ISO a partir do que o FortiOS usa: segundos desde 1970 ou texto. */
function expiryIso(rec: Record<string, unknown>): string | null {
  const raw = rec.expires ?? rec.expiry_date ?? rec.expiration_date;
  const secs = typeof raw === 'number' ? raw : typeof raw === 'string' && /^\d{9,}$/.test(raw.trim()) ? Number(raw) : null;
  if (secs !== null) return secs > 0 ? new Date(secs * 1000).toISOString().slice(0, 10) : null;
  return typeof raw === 'string' && raw.trim() ? raw.trim() : null;
}

function readLicenses(r: Reply, nowMs = Date.now()): SecurityServiceLicense[] {
  const out: SecurityServiceLicense[] = [];
  const add = (service: string, rec: Record<string, unknown>) => {
    const raw = pickStr(rec, ['status']).toLowerCase();
    if (!raw) return;
    const expiresAt = expiryIso(rec);
    const left = expiresAt ? Date.parse(expiresAt) - nowMs : Number.NaN;
    let status: SecurityServiceLicense['status'] = 'unlicensed';
    if (raw === 'expired') status = 'expired';
    else if (raw === 'warning' || raw === 'expires_soon') status = 'expiring';
    else if (/^(licensed|valid|registered|active)$/.test(raw)) {
      status = left < 0 ? 'expired' : left < 30 * DAY_MS ? 'expiring' : 'active';
    }
    out.push({ service: service.replace(/_/g, ' ').toUpperCase(), status, expiresAt });
  };
  for (const [key, raw] of Object.entries(resultsOf(r))) {
    const rec = asRecord(raw);
    add(key, rec);
    // Contratos de suporte vêm aninhados em forticare.support
    for (const [name, sub] of Object.entries(asRecord(rec.support))) add(`${key} ${name}`, asRecord(sub));
  }
  return out;
}

export async function fetchFortiOsAudit(params: FortiOsConnectParams): Promise<FortiOsAuditResult> {
  const { get, tryGet } = connectFortiOs(params);
  const statusRes = await get('monitor/system/status');

  if (statusRes.status === 401 || statusRes.status === 403) {
    throw new Error(
      'Token da API FortiOS recusado (401/403). Verifique o REST API Admin Token, perfil de leitura e Trusted Hosts.'
    );
  }
  if (statusRes.status >= 400) {
    throw new Error(`Falha ao consultar FortiOS REST API (HTTP ${statusRes.status}).`);
  }

  const statusRoot = asRecord(statusRes.data);
  const statusResults = asRecord(statusRoot.results || statusRoot);
  const model =
    pickStr(statusResults, ['model_name', 'model', 'platform_type']) || 'FortiGate Appliance';
  const serialNumber =
    pickStr(statusRoot, ['serial']) || pickStr(statusResults, ['serial', 'hostname']) || '-';
  const versionStr = pickStr(statusRoot, ['version']) || pickStr(statusResults, ['version']);
  const buildNum = pickNum(statusRoot, ['build']) ?? pickNum(statusResults, ['build']);
  const firmware = versionStr
    ? `${versionStr}${buildNum ? ` (build ${buildNum})` : ''}`
    : 'FortiOS REST API';

  const [usageRes, policyRes, policyStatsRes, vipRes, vipGroupRes, poolRes, snatRes, snatStatsRes, settingsRes] =
    await Promise.all([
      tryGet('monitor/system/resource/usage'),
      tryGet('cmdb/firewall/policy'),
      tryGet('monitor/firewall/policy'),
      tryGet('cmdb/firewall/vip', 'with_meta=1'),
      tryGet('cmdb/firewall/vipgrp'),
      tryGet('cmdb/firewall/ippool', 'with_meta=1'),
      tryGet('cmdb/firewall/central-snat-map'),
      tryGet('monitor/firewall/central-snat-map'),
      tryGet('cmdb/system/settings'),
    ]);
  const [ifaceRes, ifaceCfgRes, sdwanCfgRes, routeRes, ipsecRes, sslRes, licenseRes, stateRes, haRes, sdwanRes, sensorRes] =
    await Promise.all([
      tryGet('monitor/system/interface', IFACE_QUERY),
      tryGet('cmdb/system/interface'),
      tryGet('cmdb/system/sdwan'),
      tryGet('monitor/router/ipv4', 'ip_mask=0.0.0.0%2F0&count=200'),
      tryGet('monitor/vpn/ipsec'),
      tryGet('monitor/vpn/ssl'),
      tryGet('monitor/license/status'),
      tryGet('monitor/web-ui/state'),
      tryGet('cmdb/system/ha'),
      tryGet('monitor/virtual-wan/health-check'),
      tryGet('monitor/system/sensor-info'),
    ]);

  const usage = readUsage(usageRes);

  const state = resultsOf(stateRes);
  const rebootMs = pickNum(state, ['utc_last_reboot']);
  const snapshotMs = pickNum(state, ['snapshot_utc_time']) ?? Date.now();
  const uptimeSeconds =
    pickNum(statusResults, ['uptime', 'system_uptime']) ??
    (rebootMs && snapshotMs > rebootMs ? Math.round((snapshotMs - rebootMs) / 1000) : undefined);
  const uptimeFormatted = uptimeSeconds ? formatUptimeSeconds(uptimeSeconds) : undefined;
  const haMode = pickStr(statusResults, ['ha_mode', 'ha_role']) || pickStr(resultsOf(haRes), ['mode']);
  const haRole = haMode || undefined;

  // --- Políticas ---------------------------------------------------------------
  const policyStats = new Map<string, { hits: number; lastUsed: string | null }>();
  for (const stat of listOf(policyStatsRes)) {
    const pid = String(stat.policyid ?? stat.id ?? '');
    if (!pid) continue;
    const lastUsedSec = pickNum(stat, ['last_used']);
    policyStats.set(pid, {
      hits: pickNum(stat, ['hit_count', 'hits', 'software_bytes', 'bytes']) ?? 0,
      lastUsed:
        lastUsedSec && lastUsedSec > 0
          ? new Date(lastUsedSec * 1000).toISOString().replace('T', ' ').slice(0, 19)
          : null,
    });
  }

  const vipGroups = new Map(listOf(vipGroupRes).map((g) => [pickStr(g, ['name']), namesOf(g.member)]));
  /** Acertos das políticas ativas que usam cada VIP ou pool (o FortiOS não conta por objeto). */
  const objectHits = new Map<string, number>();
  const rules: FirewallRule[] = listOf(policyRes).map((p, idx) => {
    const pid = String(p.policyid ?? p.id ?? idx + 1);
    const stat = policyStats.get(pid);
    const enabled = pickStr(p, ['status']).toLowerCase() !== 'disable';
    const rawAction = pickStr(p, ['action']).toLowerCase();
    const hits = stat?.hits ?? 0;
    if (enabled) {
      const targets = namesOf(p.dstaddr).flatMap((n) => [n, ...(vipGroups.get(n) ?? [])]);
      for (const name of new Set([...targets.map((n) => `VIP-${n}`), ...namesOf(p.poolname).map((n) => `POOL-${n}`)])) {
        objectHits.set(name, (objectHits.get(name) ?? 0) + hits);
      }
    }
    return {
      id: pid,
      uuid: pickStr(p, ['uuid']) || undefined,
      name: pickStr(p, ['name']) || `Policy #${pid}`,
      priority: idx + 1,
      fromZone: joinNames(p.srcintf),
      toZone: joinNames(p.dstintf),
      source: policyTarget(p, 'src'),
      destination: policyTarget(p, 'dst'),
      // Com Internet Service as portas já vêm no próprio serviço
      service: namesOf(p.service).length === 0 && pickStr(p, ['internet-service']) === 'enable' ? 'Internet Service' : joinNames(p.service),
      conditions: policyConditions(p),
      action: rawAction === 'accept' || rawAction === 'ipsec' ? 'allow' : rawAction === 'deny' ? 'deny' : 'discard',
      enabled,
      applianceHits: hits,
      syslogHits: 0,
      lastHitAt: stat?.lastUsed ?? null,
      comment: pickStr(p, ['comments']),
      status: !enabled ? 'disabled' : hits === 0 ? 'unused' : 'active',
      findingReason: '',
      sourceOrigin: 'api',
    };
  });

  // --- VIPs, IP Pools e Central SNAT --------------------------------------------
  const nats: NatPolicy[] = [];
  const natsFailed: string[] = [];
  const policiesKnown = isOk(policyRes) && isOk(policyStatsRes);
  // Com Central NAT ligado o VIP vale sem estar em política nenhuma
  const centralNat = pickStr(resultsOf(settingsRes), ['central-nat']) === 'enable';
  const snats = listOf(snatRes);
  const snatPools = new Set(snats.flatMap((n) => namesOf(n['nat-ippool'] ?? n.nat_ippool)));
  /** Uso de um objeto: pelas políticas ou, fora delas, pelo número de referências que o FortiOS informa. */
  const usageOf = (id: string, obj: Record<string, unknown>, elsewhere: boolean) => {
    const hits = objectHits.get(id);
    const byRef = (pickNum(obj, ['q_ref']) ?? 0) > 0;
    return {
      applianceHits: hits ?? 0,
      referenced: hits !== undefined || byRef || elsewhere,
      hitsKnown: policiesKnown && (hits !== undefined || !(byRef || elsewhere)),
    };
  };
  const base = { syslogHits: 0, lastHitAt: null, status: 'active' as const, findingReason: '', sourceOrigin: 'api' as const };

  if (!isOk(vipRes)) natsFailed.push('VIP-');
  for (const vip of listOf(vipRes)) {
    const name = pickStr(vip, ['name']) || `VIP ${nats.length + 1}`;
    const enabled = pickStr(vip, ['status']).toLowerCase() !== 'disable';
    nats.push({
      ...base,
      id: `VIP-${name}`,
      uuid: pickStr(vip, ['uuid']) || undefined,
      name,
      priority: nats.length + 1,
      inboundInterface: isAll(pickStr(vip, ['extintf'])) ? 'Any' : pickStr(vip, ['extintf']) || 'Any',
      outboundInterface: 'internal',
      origSource: 'Any',
      transSource: 'Original',
      origDestination: pickStr(vip, ['extip']) || '-',
      transDestination: namesOf(vip.mappedip).join(', ') || pickStr(vip, ['mapped-addr']) || UNKNOWN_TARGET,
      origService: pickStr(vip, ['portforward']) === 'enable' ? pickStr(vip, ['extport']) || 'Any' : 'Any',
      transService: pickStr(vip, ['portforward']) === 'enable' ? pickStr(vip, ['mappedport']) || 'Original' : 'Original',
      enabled,
      ...usageOf(`VIP-${name}`, vip, centralNat),
      comment: pickStr(vip, ['comment']),
    });
  }

  if (!isOk(poolRes)) natsFailed.push('POOL-');
  for (const pool of listOf(poolRes)) {
    const name = pickStr(pool, ['name']) || `POOL ${nats.length + 1}`;
    const startIp = pickStr(pool, ['startip']);
    const endIp = pickStr(pool, ['endip']);
    nats.push({
      ...base,
      id: `POOL-${name}`,
      name,
      priority: nats.length + 1,
      inboundInterface: 'Any',
      outboundInterface: pickStr(pool, ['associated-interface']) || 'Any',
      origSource: 'Any',
      transSource: endIp && endIp !== startIp ? `${startIp}-${endIp}` : startIp || '-',
      origDestination: 'Any',
      transDestination: 'Original',
      origService: 'Any',
      transService: 'Original',
      enabled: true,
      ...usageOf(`POOL-${name}`, pool, snatPools.has(name)),
      comment: pickStr(pool, ['comments']),
    });
  }

  // Sem Central NAT esta tabela pode nem existir: só é falha quando ela deveria estar lá
  if (!isOk(snatRes) && (centralNat || snatRes.status === 0 || snatRes.status >= 500) && !(isOk(settingsRes) && !centralNat)) {
    natsFailed.push('SNAT-');
  }
  const snatStats = new Map(
    listOf(snatStatsRes).flatMap((s): Array<[string, number]> => {
      const hits = pickNum(s, ['hit_count', 'hits']);
      return hits === null ? [] : [[String(s.policyid ?? s.id ?? ''), hits]];
    })
  );
  for (const snat of snats) {
    const sid = String(snat.policyid ?? nats.length + 1);
    const field = (key: string) => snat[key] ?? snat[key.replace(/-/g, '_')];
    nats.push({
      ...base,
      id: `SNAT-${sid}`,
      uuid: pickStr(snat, ['uuid']) || undefined,
      name: `Central SNAT #${sid}`,
      priority: nats.length + 1,
      inboundInterface: joinNames(snat.srcintf),
      outboundInterface: joinNames(snat.dstintf),
      origSource: joinNames(field('orig-addr')),
      transSource: namesOf(field('nat-ippool')).join(', ') || 'IP da interface',
      origDestination: joinNames(field('dst-addr')),
      transDestination: 'Original',
      origService: 'Any',
      transService: 'Original',
      enabled: pickStr(snat, ['status']).toLowerCase() !== 'disable',
      applianceHits: snatStats.get(sid) ?? 0,
      hitsKnown: snatStats.has(sid),
      comment: pickStr(snat, ['comments']),
    });
  }

  // --- Interfaces ---------------------------------------------------------------
  const ifaceCfg = new Map(listOf(ifaceCfgRes).map((i) => [pickStr(i, ['name']), i]));
  const defaultRoutes = listOf(routeRes)
    .filter((r) => pickStr(r, ['ip_mask']) === '0.0.0.0/0')
    .sort((a, b) => (pickNum(a, ['distance']) ?? 0) - (pickNum(b, ['distance']) ?? 0) || (pickNum(a, ['priority']) ?? 0) - (pickNum(b, ['priority']) ?? 0))
    .map((r) => pickStr(r, ['interface']));
  const sdwanMembers = asArray(resultsOf(sdwanCfgRes).members).map((m) => pickStr(m, ['interface']));
  const roleOf = (name: string) => pickStr(ifaceCfg.get(name) ?? {}, ['role']).toLowerCase();
  const isTunnel = (name: string) => pickStr(ifaceCfg.get(name) ?? {}, ['type']).toLowerCase() === 'tunnel';
  const isWan = (name: string) => {
    const role = roleOf(name);
    if (role === 'wan') return true;
    if (role === 'lan' || role === 'dmz') return false;
    // Papel não definido: vale por onde sai a internet e, por último, o nome
    return sdwanMembers.includes(name) || (defaultRoutes.includes(name) && !isTunnel(name)) || /wan/i.test(name);
  };
  const entries = readIfaceEntries(ifaceRes);
  const wanNames = entries.map(([name]) => name).filter(isWan);
  const primaryWan = defaultRoutes.find((n) => wanNames.includes(n)) ?? wanNames[0];

  const interfaces = entries.map(([name, rec]): InterfaceTelemetry => {
    const cfg = ifaceCfg.get(name) ?? {};
    const wan = wanNames.includes(name);
    const cfgIp = pickStr(cfg, ['ip']).split(' ')[0];
    const ip = [pickStr(rec, ['ip']), cfgIp].find((v) => v && v !== '0.0.0.0') ?? '-';
    return {
      name,
      zone: wan ? 'WAN' : isTunnel(name) ? 'VPN' : roleOf(name) === 'dmz' || /dmz/i.test(name) ? 'DMZ' : 'LAN',
      ip,
      linkStatus: linkIsUp(rec) ? 'up' : 'down',
      // VLAN e túnel não têm velocidade própria: 0 = desconhecida, sem porcentagem de uso inventada
      linkSpeedMbps: Math.max(0, pickNum(rec, ['speed']) ?? 0),
      rxMbps: 0,
      txMbps: 0,
      rxBytes: pickNum(rec, ['rx_bytes']) ?? 0,
      txBytes: pickNum(rec, ['tx_bytes']) ?? 0,
      rxErrors: pickNum(rec, ['rx_errors']) ?? 0,
      txErrors: pickNum(rec, ['tx_errors']) ?? 0,
      utilizationPercent: 0,
      role: name === primaryWan ? 'wan-primary' : wan ? 'wan-failover' : 'internal',
      ...(pickStr(cfg, ['status']).toLowerCase() === 'down' ? { adminDown: true } : {}),
    };
  });

  return {
    rules,
    rulesOk: isOk(policyRes),
    nats,
    natsFailed,
    model,
    firmware,
    serialNumber,
    uptimeFormatted,
    uptimeSeconds,
    cpuPercent: usage.cpuPercent,
    memoryPercent: usage.memoryPercent,
    activeConnections: usage.activeConnections,
    maxConnections: null,
    haRole,
    telemetry: {
      interfaces,
      vpns: readVpns(ipsecRes, sslRes),
      licenses: readLicenses(licenseRes),
      health: {
        at: new Date().toISOString(),
        diskPercent: usage.diskPercent,
        sessionRate: usage.sessionRate,
        ha: haMode && haMode !== 'standalone' ? { mode: haMode, members: [] } : null,
        sdwan: readSdwan(sdwanRes),
        sensors: readSensors(sensorRes),
      },
    },
  };
}
