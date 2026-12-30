import crypto from 'node:crypto';
import { asRecord } from './clientUtils.ts';
import { parseSonicOsJson, readTarget } from './parsers.ts';
import type {
  ConfigItemDiff,
  ConfigSectionDiff,
  ConfigSectionStatus,
  ConfigSnapshotChanges,
} from './types.ts';

/**
 * Snapshot diário da configuração. A divisão por categorias e os caminhos alternativos por versão do
 * SonicOS vêm do SonicWall Migrator; aqui a leitura distingue "vazio" de "não consegui ler".
 */

export type Item = Record<string, unknown>;

export interface CollectedSection {
  key: string;
  status: ConfigSectionStatus;
  items: Item[];
  parts: string;
}

/** Cada item de `sources` é uma parte da categoria; dentro dele, os caminhos possíveis por versão. */
export const SONICWALL_SECTIONS: Array<{ key: string; label: string; sources: string[][] }> = [
  { key: 'access_rules', label: 'Regras de acesso', sources: [['/access-rules/ipv4', '/access-rules']] },
  { key: 'nat_policies', label: 'Políticas NAT', sources: [['/nat-policies/ipv4', '/nat-policies']] },
  {
    key: 'address_objects',
    label: 'Objetos de endereço',
    sources: [['/address-objects/ipv4'], ['/address-objects/ipv6'], ['/address-objects/mac'], ['/address-objects/fqdn']],
  },
  { key: 'address_groups', label: 'Grupos de endereço', sources: [['/address-groups/ipv4'], ['/address-groups/ipv6']] },
  { key: 'service_objects', label: 'Objetos de serviço', sources: [['/service-objects']] },
  { key: 'service_groups', label: 'Grupos de serviço', sources: [['/service-groups']] },
  { key: 'zones', label: 'Zonas', sources: [['/zones']] },
  { key: 'interfaces', label: 'Interfaces', sources: [['/interfaces/ipv4']] },
  {
    key: 'routes',
    label: 'Rotas',
    sources: [['/route-policies/ipv4', '/routing-policies/ipv4', '/routing/policies/ipv4', '/routing-rules/ipv4']],
  },
  {
    key: 'vpn_policies',
    label: 'Políticas VPN',
    sources: [
      ['/vpn/policies/ipv4/site-to-site', '/vpn/policies/site-to-site', '/vpn/policies/ipv4'],
      ['/vpn/policies/ipv4/tunnel-interface'],
    ],
  },
  {
    key: 'dhcp_scopes',
    label: 'Escopos DHCP',
    sources: [['/dhcp-server/ipv4/scopes/dynamic', '/dhcp/server/ipv4', '/dhcp-server/ipv4/scopes']],
  },
  { key: 'schedules', label: 'Agendamentos', sources: [['/schedules']] },
];

/** Tabelas do FortiOS (cmdb). As chaves iguais às do SonicWall têm o mesmo sentido e tratamento. */
export const FORTIGATE_SECTIONS: Array<{ key: string; label: string; sources: string[][] }> = [
  { key: 'access_rules', label: 'Regras de acesso', sources: [['firewall/policy']] },
  { key: 'nat_policies', label: 'Políticas NAT', sources: [['firewall/central-snat-map']] },
  { key: 'vips', label: 'VIPs', sources: [['firewall/vip']] },
  { key: 'vip_groups', label: 'Grupos de VIP', sources: [['firewall/vipgrp']] },
  { key: 'ip_pools', label: 'IP Pools', sources: [['firewall/ippool']] },
  { key: 'address_objects', label: 'Objetos de endereço', sources: [['firewall/address'], ['firewall/address6']] },
  { key: 'address_groups', label: 'Grupos de endereço', sources: [['firewall/addrgrp'], ['firewall/addrgrp6']] },
  { key: 'service_objects', label: 'Objetos de serviço', sources: [['firewall.service/custom']] },
  { key: 'service_groups', label: 'Grupos de serviço', sources: [['firewall.service/group']] },
  { key: 'zones', label: 'Zonas', sources: [['system/zone']] },
  { key: 'interfaces', label: 'Interfaces', sources: [['system/interface']] },
  { key: 'sdwan', label: 'SD-WAN', sources: [['system/sdwan']] },
  { key: 'routes', label: 'Rotas', sources: [['router/static']] },
  { key: 'policy_routes', label: 'Rotas por política', sources: [['router/policy']] },
  { key: 'vpn_policies', label: 'Políticas VPN', sources: [['vpn.ipsec/phase1-interface'], ['vpn.ipsec/phase2-interface']] },
  { key: 'dhcp_scopes', label: 'Escopos DHCP', sources: [['system.dhcp/server']] },
  { key: 'schedules', label: 'Agendamentos', sources: [['firewall.schedule/recurring'], ['firewall.schedule/onetime']] },
  { key: 'webfilter_profiles', label: 'Perfis de filtro web', sources: [['webfilter/profile']] },
  { key: 'ips_sensors', label: 'Sensores IPS', sources: [['ips/sensor']] },
  { key: 'antivirus_profiles', label: 'Perfis de antivírus', sources: [['antivirus/profile']] },
  { key: 'application_lists', label: 'Controle de aplicações', sources: [['application/list']] },
  { key: 'local_users', label: 'Usuários locais', sources: [['user/local']] },
  { key: 'user_groups', label: 'Grupos de usuários', sources: [['user/group']] },
  { key: 'admins', label: 'Administradores', sources: [['system/admin']] },
];

const LABELS = new Map([...FORTIGATE_SECTIONS, ...SONICWALL_SECTIONS].map((s) => [s.key, s.label]));
export const sectionLabel = (key: string) => LABELS.get(key) ?? key;

/** Lista de itens da resposta, ou null quando o firewall não entregou uma lista. */
export function listItems(data: unknown): Item[] | null {
  const isItem = (v: unknown): v is Item => Boolean(v && typeof v === 'object' && !Array.isArray(v));
  if (Array.isArray(data)) return data.filter(isItem);
  const rec = asRecord(data);
  if (asRecord(rec.status).success === false) return null;
  const list = Object.entries(rec).find(([k, v]) => k !== 'status' && Array.isArray(v));
  return list ? (list[1] as unknown[]).filter(isItem) : null;
}

const SECRET_KEY = /pass(word|phrase|wd)|secret|psk|pre[_-]?shared|community|token|credential|private[_-]key|(^|[_-])key$|[_-]pwd$/i;
const REMOVED = '[removido]';

/** Troca senhas, chaves e segredos por um marcador, em qualquer profundidade. */
export function redactSecrets(value: unknown, secret = false): unknown {
  if (Array.isArray(value)) return value.map((v) => redactSecrets(v, secret));
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, redactSecrets(v, secret || SECRET_KEY.test(k))])
    );
  }
  return secret && (typeof value === 'number' || (typeof value === 'string' && value !== '')) ? REMOVED : value;
}

/** JSON com chaves em ordem fixa: o firewall pode mudar a ordem sem ter mudado a configuração. */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    const o = value as Item;
    return `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

const WRAPPERS = ['ipv4', 'ipv6', 'mac', 'fqdn'];

/** Tira o invólucro {"ipv4": {...}} quando ele é a única chave. */
function unwrap(item: Item): { type: string; body: Item } {
  const keys = Object.keys(item);
  if (keys.length === 1 && WRAPPERS.includes(keys[0]) && item[keys[0]] && typeof item[keys[0]] === 'object') {
    return { type: keys[0], body: asRecord(item[keys[0]]) };
  }
  return { type: '', body: item };
}

function itemName(key: string, body: Item): string {
  // FortiGate: política tem número e interfaces; rota só tem número
  if (body.policyid !== undefined) {
    const side = (v: unknown) => (Array.isArray(v) ? v.map(String).join(', ') : '?') || '?';
    return `${typeof body.name === 'string' && body.name ? body.name : 'Política'} #${String(body.policyid)} (${side(body.srcintf)} → ${side(body.dstintf)})`;
  }
  if (body['seq-num'] !== undefined) return `#${String(body['seq-num'])}`;
  const name = typeof body.name === 'string' ? body.name : typeof body.comment === 'string' ? body.comment : '';
  if (key === 'access_rules') {
    return `${name || 'Regra sem nome'} (${String(body.from ?? '?')} → ${String(body.to ?? '?')})`;
  }
  if (key === 'interfaces' && (typeof body.vlan === 'number' || typeof body.vlan === 'string')) {
    return `${name}:V${body.vlan}`;
  }
  return name || (typeof body.id === 'string' || typeof body.id === 'number' ? `#${body.id}` : 'Item sem nome');
}

function indexItems(key: string, items: Item[]): Map<string, { name: string; body: Item; raw: Item }> {
  const map = new Map<string, { name: string; body: Item; raw: Item }>();
  for (const raw of items) {
    const { type, body } = unwrap(raw);
    const name = itemName(key, body);
    const number = body.policyid ?? body['seq-num'];
    const base = typeof body.uuid === 'string' && body.uuid ? `uuid:${body.uuid}` : `${type}:${number === undefined ? name : `#${String(number)}`}`;
    let id = base;
    for (let n = 2; map.has(id); n += 1) id = `${base}#${n}`;
    map.set(id, { name, body, raw });
  }
  return map;
}

/** Prepara a categoria para gravar: sem segredos, em ordem estável, com o hash do conteúdo. */
export function sealSection(section: CollectedSection): { json: string; hash: string; count: number } {
  let items = section.items.map((i) => redactSecrets(i) as Item);
  // A ordem das regras e dos NATs é configuração; nas demais listas, não
  if (section.key !== 'access_rules' && section.key !== 'nat_policies') {
    items = items.map((i) => [canonical(i), i] as const).sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([, i]) => i);
  }
  const json = canonical(items);
  return { json, hash: crypto.createHash('sha256').update(json).digest('hex'), count: items.length };
}

function flatten(value: unknown, path = '', out = new Map<string, string>()): Map<string, string> {
  if (Array.isArray(value)) {
    out.set(path, value.map((v) => (v && typeof v === 'object' ? canonical(v) : String(v))).sort().join(', '));
  } else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) flatten(v, path ? `${path}.${k}` : k, out);
  } else {
    out.set(path, value === null || value === undefined ? '' : String(value));
  }
  return out;
}

const HIDDEN_FIELDS = new Set(['uuid', 'id']);
const MAX_VALUE = 2000;
const cut = (v: string | undefined) => (v === undefined ? null : v.length > MAX_VALUE ? `${v.slice(0, MAX_VALUE)}…` : v);

const TARGET_FIELDS = ['source', 'destination', 'service', 'translated_source', 'translated_destination', 'translated_service'];

/** Mostra "Origem: SRV → Any" em vez dos campos internos, desde que a troca apareça nessa forma curta. */
function readable(before: Item | null, after: Item | null): [Item | null, Item | null] {
  const a = before && { ...before };
  const b = after && { ...after };
  for (const k of TARGET_FIELDS) {
    const ta = a ? readTarget(a[k]) : null;
    const tb = b ? readTarget(b[k]) : null;
    if ((a && a[k] !== undefined && !ta) || (b && b[k] !== undefined && !tb)) continue;
    const port = (x: Item | null) => asRecord(x?.[k]).port;
    const samePort = canonical(port(a)) === canonical(port(b));
    if (a && b && ta === tb && samePort) continue;
    for (const [side, text] of [[a, ta], [b, tb]] as const) {
      if (!side || side[k] === undefined) continue;
      const p = port(side);
      if (p !== undefined && !(asRecord(p).any === true && samePort)) side[`${k}.port`] = readTarget(p) ?? canonical(p);
      side[k] = text;
    }
  }
  return [a, b];
}

function diffFields(rawBefore: Item | null, rawAfter: Item | null): ConfigItemDiff['fields'] {
  const [before, after] = readable(rawBefore, rawAfter);
  const a = before ? flatten(before) : new Map<string, string>();
  const b = after ? flatten(after) : new Map<string, string>();
  return [...new Set([...a.keys(), ...b.keys()])]
    .filter((p) => !HIDDEN_FIELDS.has(p) && a.get(p) !== b.get(p))
    .map((p) => ({ path: p, before: cut(a.get(p)), after: cut(b.get(p)) }));
}

function isOpenToAny(raw: Item | undefined): boolean {
  if (!raw) return false;
  if (raw.policyid !== undefined) {
    const all = (v: unknown) => Array.isArray(v) && v.some((n) => /^all$/i.test(String(n)));
    const none = (v: unknown) => !Array.isArray(v) || v.length === 0;
    const off = (k: string) => raw[k] !== 'enable';
    return (
      raw.status !== 'disable' && raw.action === 'accept' && all(raw.srcaddr) && all(raw.dstaddr) && all(raw.service) &&
      none(raw.groups) && none(raw.users) && (raw.schedule === undefined || raw.schedule === 'always') &&
      ['srcaddr-negate', 'dstaddr-negate', 'service-negate', 'internet-service', 'internet-service-src'].every(off)
    );
  }
  const r = parseSonicOsJson({ access_rules: [raw] }, 'api').rules[0];
  return Boolean(r && r.enabled && r.action === 'allow' && !r.conditions && r.source === 'Any' && r.destination === 'Any' && r.service === 'Any');
}

export function diffSection(key: string, before: Item[], after: Item[]): ConfigSectionDiff {
  const a = indexItems(key, before);
  const b = indexItems(key, after);
  const items: ConfigItemDiff[] = [];
  const opened = (now: Item, prev?: Item) =>
    key === 'access_rules' && isOpenToAny(now) && !isOpenToAny(prev) ? { opened: true } : {};
  for (const [id, now] of b) {
    const prev = a.get(id);
    if (!prev) {
      items.push({ kind: 'added', name: now.name, ...opened(now.raw), fields: diffFields(null, now.body) });
      continue;
    }
    const fields = diffFields(prev.body, now.body);
    if (fields.length > 0) items.push({ kind: 'modified', name: now.name, ...opened(now.raw, prev.raw), fields });
  }
  for (const [id, prev] of a) {
    if (!b.has(id)) items.push({ kind: 'removed', name: prev.name, fields: diffFields(prev.body, null) });
  }
  const ordered = key === 'access_rules' || key === 'nat_policies';
  const commonA = ordered ? [...a.keys()].filter((id) => b.has(id)) : [];
  const commonB = ordered ? [...b.keys()].filter((id) => a.has(id)) : [];
  const reordered = commonA.some((id, i) => id !== commonB[i]);
  const total = (kind: ConfigItemDiff['kind']) => items.filter((i) => i.kind === kind).length;
  return {
    key,
    label: sectionLabel(key),
    ...(reordered ? { reordered } : {}),
    totals: { added: total('added'), removed: total('removed'), modified: total('modified') },
    items,
  };
}

/** Resumo guardado com o snapshot: alimenta a lista e o alerta sem reabrir o conteúdo. */
export function summarizeDiffs(diffs: ConfigSectionDiff[]): ConfigSnapshotChanges {
  const sections: ConfigSnapshotChanges['sections'] = {};
  const opened: string[] = [];
  for (const d of diffs) {
    if (d.items.length === 0 && !d.reordered) continue;
    sections[d.key] = { ...d.totals, ...(d.reordered ? { reordered: true } : {}) };
    for (const i of d.items) if (i.opened) opened.push(i.name);
  }
  return { sections, opened: opened.slice(0, 50) };
}

const DAY_FORMAT = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Sao_Paulo', year: 'numeric', month: '2-digit', day: '2-digit' });
/** Dia no fuso de Brasília (AAAA-MM-DD): o contêiner roda em UTC. */
export const snapshotDay = (at: Date) => DAY_FORMAT.format(at);
