import type { HttpFilter } from './httpFilter.ts';
import type { FacetField } from './facets.ts';
import {
  aggregateAccessDb,
  aggregateBehaviorDb,
  aggregateCategorySummaryDb,
  aggregateFacetsDb,
  aggregateHourOfDayDb,
  aggregateHttpInsightsDb,
  aggregatePortsDb,
  aggregateRadarDb,
  APPCAT_HINT_SQL,
  CONN_COUNT_SQL,
  HOST_HINT_SQL,
} from './dbAggregations.ts';
import { extractDestinationHints } from '../shared/destinations.ts';
import fs from 'node:fs/promises';
import path from 'node:path';
import { Pool, type PoolClient } from 'pg';
import type { InterfaceBucket } from './liveTelemetry.ts';
import type {
  AiProviderSettings,
  AlertRecord,
  ApplianceMetadata,
  ConfigSnapshotInfo,
  DataStore,
  MetricPoint,
  MetricSample,
  NotificationSettings,
  UdpListenerConfig,
  FirewallRule,
  FirewallSiteRecord,
  FirewallVendor,
  NatPolicy,
  SyslogEvent,
  TelemetrySnapshot,
} from './types.ts';

export interface StoredUserRecord {
  username: string;
  passwordHash: string;
  role: 'admin' | 'viewer';
  /** Vendors que um usuário "viewer" pode ver. Ignorado (acesso total) quando role é "admin". */
  vendors: FirewallVendor[];
  createdAt: string;
}

export interface AuthSecretsRecord {
  sessionSecret: string;
  encryptionKey: string;
}

export interface SyslogStats {
  total: number;
  oldestAt: string | null;
  newestAt: string | null;
  byAction: Record<string, number>;
  bySeverity: Record<string, number>;
  hourly: Array<{ startMs: number; total: number; allow: number; blocked: number }>;
}

/** Teto de linhas contadas numa busca (acima disso a tela mostra "10.000+"). */
export const SYSLOG_COUNT_CAP = 10_000;

/** Acima disso o filtro e "comum" e a pagina e montada pelo indice de tempo (ver querySyslogs). */
const SYSLOG_FAST_PAGE_MIN_COUNT = 500;
const SYSLOG_PROBE_ROWS = 10_000;
const SYSLOG_PROBE_MIN_MATCHES = 100;
const SYSLOG_FAST_PAGE_TIMEOUT_MS = 3000;

// ---- Resumo por hora das conexões (syslog_flow_hourly). Mesmas expressões da agregação crua do
// Behavior (dbAggregations.aggregateBehaviorDb), aplicadas às linhas recém-inseridas ou ao backfill.
const FLOW_NUM = (key: string) =>
  `(CASE WHEN payload_json->>'${key}' ~ '^[0-9]{1,18}$' THEN (payload_json->>'${key}')::bigint ELSE 0 END)`;
const FLOW_SELECT = `date_trunc('hour', event_at) AS b,
       COALESCE(payload_json->>'srcIp', '') AS src,
       payload_json->>'dstIp' AS dst,
       split_part(COALESCE(payload_json->>'protocol', ''), '/', 1) AS proto,
       COALESCE(payload_json->>'dstPort', '') AS port,
       (action IN ('drop','deny','reset')) AS blk,
       ${CONN_COUNT_SQL} AS c,
       sum(${FLOW_NUM('bytesSent')} + ${FLOW_NUM('bytesRcvd')})::bigint AS bytes,
       max(event_at) AS last_at,
       max(NULLIF(NULLIF(payload_json->>'srcZone', '-'), '')) FILTER (WHERE length(payload_json->>'srcZone') = 2) AS zone`;
const FLOW_WHERE = `action <> 'system' AND COALESCE(payload_json->>'dstIp', '') NOT IN ('', '-')`;
const RADAR_SELECT = `date_trunc('hour', event_at) AS b,
       COALESCE(payload_json->>'srcIp', '') AS src, COALESCE(payload_json->>'srcZone', '') AS zone,
       COALESCE(payload_json->>'user', '') AS usr, payload_json->>'dstIp' AS dst,
       ${HOST_HINT_SQL} AS host, ${APPCAT_HINT_SQL} AS appcat,
       COALESCE(payload_json->>'protocol', '') AS proto, COALESCE(payload_json->>'dstPort', '') AS port,
       COALESCE(payload_json->>'appName', '') AS app,
       (action IN ('drop','deny','reset')) AS blk,
       ${CONN_COUNT_SQL} AS c,
       sum(${FLOW_NUM('bytesSent')} + ${FLOW_NUM('bytesRcvd')})::bigint AS bytes,
       max(event_at) AS last_at`;
const RADAR_COLS = 'b, src, zone, usr, dst, host, appcat, proto, port, app, blk';
const RADAR_UPSERT = `ON CONFLICT (site_id, bucket, src, zone, usr, dst, host, appcat, proto, port, app, blocked) DO UPDATE SET
               c = syslog_radar_hourly.c + EXCLUDED.c,
               bytes = syslog_radar_hourly.bytes + EXCLUDED.bytes,
               last_at = GREATEST(syslog_radar_hourly.last_at, EXCLUDED.last_at)`;
const FLOW_UPSERT = `ON CONFLICT (site_id, bucket, src, dst, proto, port, blocked) DO UPDATE SET
               c = syslog_flow_hourly.c + EXCLUDED.c,
               bytes = syslog_flow_hourly.bytes + EXCLUDED.bytes,
               last_at = GREATEST(syslog_flow_hourly.last_at, EXCLUDED.last_at),
               zone = COALESCE(EXCLUDED.zone, syslog_flow_hourly.zone)`;

export class SyslogSearchTimeoutError extends Error {
  readonly timeoutMs: number;
  constructor(timeoutMs: number) {
    super(`A busca excedeu o tempo limite de ${Math.round(timeoutMs / 1000)} s`);
    this.name = 'SyslogSearchTimeoutError';
    this.timeoutMs = timeoutMs;
  }
}

export interface SyslogQuery {
  search?: string;
  srcIp?: string;
  dstIp?: string;
  /** Nome da regra/política (SonicWall ruleRef, FortiGate policyname ou Policy-<id>) ou da regra de NAT; trecho. */
  rule?: string;
  action?: string;
  severity?: string;
  device?: string;
  /** Intervalos de porta de destino [de, até]; vazio = qualquer. */
  dstPorts?: Array<[number, number]>;
  /** Nome exato da categoria (ex.: "Application Load Balancer"). */
  category?: string;
  /** Filtros dos access logs do ALB (método, endpoint, host, target group, IP do target, status). */
  http?: HttpFilter;
  sinceIso?: string;
  /** Fim do período (exclusivo), para buscas históricas com data de/até. */
  untilIso?: string;
  /** Paginação por cursor (mais rápida que OFFSET em páginas profundas): última linha da página anterior. */
  cursor?: { at: string; id: string };
  /** Não conta as correspondências (a tela pede a contagem à parte, sem travar a página). */
  skipCount?: boolean;
  limit: number;
  offset: number;
}

/** Cursor opaco "instante|id" da última linha de uma página. */
export function encodeSyslogCursor(at: string, id: string): string {
  return Buffer.from(`${at}|${id}`).toString('base64url');
}

export function decodeSyslogCursor(raw: unknown): { at: string; id: string } | undefined {
  if (typeof raw !== 'string' || !raw) return undefined;
  try {
    const text = Buffer.from(raw, 'base64url').toString('utf8');
    const cut = text.indexOf('|');
    if (cut <= 0) return undefined;
    const at = text.slice(0, cut);
    if (Number.isNaN(Date.parse(at))) return undefined;
    return { at, id: text.slice(cut + 1) };
  } catch {
    return undefined;
  }
}

const FULL_IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

/** Monta o WHERE da busca de syslogs. As primeiras `baseCount` condições são firewall, período e cursor. */
export function buildSyslogWhere(siteId: string, q: Omit<SyslogQuery, 'limit' | 'offset'>): { where: string[]; params: unknown[]; baseCount: number } {
  const where: string[] = ['site_id = $1'];
  const params: unknown[] = [siteId];
  const like = (raw: string) => `%${raw.toLowerCase().replace(/[\\%_]/g, (c) => `\\${c}`)}%`;

  if (q.sinceIso) {
    params.push(q.sinceIso);
    where.push(`ingested_at >= $${params.length}`);
  }
  if (q.untilIso) {
    params.push(q.untilIso);
    where.push(`ingested_at < $${params.length}`);
  }
  if (q.cursor) {
    params.push(q.cursor.at, q.cursor.id);
    where.push(`(ingested_at, id) < ($${params.length - 1}::timestamptz, $${params.length})`);
  }
  const baseCount = where.length;

  if (q.action && q.action !== 'all') {
    if (q.action === 'blocked') {
      where.push(`action IN ('drop', 'deny', 'reset')`);
    } else {
      params.push(q.action);
      where.push(`action = $${params.length}`);
    }
  }
  if (q.severity && q.severity !== 'all') {
    params.push(q.severity);
    where.push(`severity = $${params.length}`);
  }
  // Os filtros por dispositivo e IP leem o JSON (sem indice). Cada um ganha antes uma condicao
  // NECESSARIA sobre search_text, que tem indice trigram: o banco estreita os candidatos pelo
  // indice e so entao confere o campo exato. O resultado e identico, so muito mais barato.
  if (q.device && q.device !== 'all') {
    params.push(q.device);
    const exact = params.length;
    params.push(like(q.device));
    where.push(`search_text LIKE $${params.length}`);
    where.push(`(payload_json->>'firewallHost' = $${exact} OR payload_json->>'serialNumber' = $${exact})`);
  }
  if (q.search) {
    params.push(like(q.search));
    where.push(`search_text LIKE $${params.length}`);
  }
  if (q.rule) {
    params.push(like(q.rule.trim()));
    where.push(`search_text LIKE $${params.length}`);
    where.push(
      `(LOWER(COALESCE(payload_json->>'ruleRef', '')) LIKE $${params.length} OR LOWER(COALESCE(payload_json->>'natRuleRef', '')) LIKE $${params.length})`
    );
  }
  // IPv4 completo: igualdade (usa o índice por IP e não varre o índice de texto inteiro, que para um
  // IP interno muito ativo vira milhões de linhas e estourava o tempo). Parcial: continua por texto.
  for (const [field, value] of [['srcIp', q.srcIp], ['dstIp', q.dstIp]] as const) {
    if (!value) continue;
    const ip = value.trim();
    if (FULL_IPV4.test(ip)) {
      params.push(ip);
      where.push(`payload_json->>'${field}' = $${params.length}`);
    } else {
      params.push(like(ip));
      where.push(`search_text LIKE $${params.length}`);
      where.push(`LOWER(COALESCE(payload_json->>'${field}', '')) LIKE $${params.length}`);
    }
  }
  if (q.category) {
    params.push(q.category);
    where.push(`payload_json->>'categoryName' = $${params.length}`);
  }
  if (q.http) {
    const h = q.http;
    const meta = (key: string) => `LOWER(COALESCE(payload_json#>>'{meta,${key}}', ''))`;
    where.push(`payload_json#>>'{meta,method}' IS NOT NULL`);
    if (h.methods.length) {
      params.push(h.methods);
      where.push(`payload_json#>>'{meta,method}' = ANY($${params.length}::text[])`);
    }
    if (h.host) {
      params.push(like(h.host));
      // o host faz parte da mensagem indexada: o índice trigram estreita antes de conferir o campo
      where.push(`search_text LIKE $${params.length}`);
      where.push(`${meta('host')} LIKE $${params.length}`);
    }
    if (h.endpoint) {
      params.push(like(h.endpoint));
      where.push(`(${meta('path')} LIKE $${params.length} OR ${meta('pathGroup')} LIKE $${params.length} OR ${meta('uri')} LIKE $${params.length} OR ${meta('uriGroup')} LIKE $${params.length})`);
    }
    if (h.targetGroup) {
      params.push(like(h.targetGroup));
      where.push(`${meta('targetGroup')} LIKE $${params.length}`);
    }
    if (h.targetIp) {
      params.push(like(h.targetIp));
      where.push(`${meta('targetIp')} LIKE $${params.length}`);
    }
    if (h.ruleId) {
      params.push(like(h.ruleId));
      where.push(`(${meta('ruleId')} LIKE $${params.length} OR ${meta('innerRule')} LIKE $${params.length})`);
    }
    if (h.webAcl) {
      params.push(like(h.webAcl));
      where.push(`${meta('webAcl')} LIKE $${params.length}`);
    }
    if (h.wafActions.length) {
      params.push(h.wafActions);
      where.push(`UPPER(COALESCE(payload_json#>>'{meta,wafAction}', '')) = ANY($${params.length}::text[])`);
    }
    if (h.statuses.length) {
      const parts = h.statuses.map((s) => {
        const isClass = s.endsWith('xx');
        params.push(isClass ? `${s[0]}%` : s);
        return isClass
          ? `payload_json#>>'{meta,status}' LIKE $${params.length}`
          : `payload_json#>>'{meta,status}' = $${params.length}`;
      });
      where.push(`(${parts.join(' OR ')})`);
    }
  }
  if (q.dstPorts && q.dstPorts.length > 0) {
    // Portas avulsas (até 6, sem intervalo): o texto indexado traz " <ip destino> <porta> <protocolo>",
    // então " 443 " é condição NECESSÁRIA e o índice trigram estreita antes de ler o JSON.
    const singles = q.dstPorts.filter(([from, to]) => from === to);
    if (singles.length === q.dstPorts.length && singles.length <= 6) {
      const ors = singles.map(([port]) => {
        params.push(`% ${Math.trunc(port)} %`);
        return `search_text LIKE $${params.length}`;
      });
      where.push(`(${ors.join(' OR ')})`);
    }
    const parts: string[] = [];
    for (const [from, to] of q.dstPorts.slice(0, 20)) {
      params.push(Math.trunc(from), Math.trunc(to));
      parts.push(`(payload_json->>'dstPort')::int BETWEEN $${params.length - 1} AND $${params.length}`);
    }
    // só compara quando é número (evita erro de cast em registros sem porta)
    where.push(`(payload_json->>'dstPort') ~ '^[0-9]{1,5}$' AND (${parts.join(' OR ')})`);
  }
  return { where, params, baseCount };
}

/** Instante usado para agrupar o evento por hora (ver resolveEventTimeMs no engine). */
export type EventTimeResolver = (ev: SyslogEvent) => number;

export function buildSyslogSearchText(ev: SyslogEvent): string {
  // O nome do destino (FQDN que o firewall registrou no log) também é pesquisável, com índice
  const host = extractDestinationHints(ev.raw).host ?? '';
  return `${ev.firewallHost} ${ev.serialNumber} ${ev.srcIp} ${ev.dstIp} ${ev.dstPort ?? ''} ${ev.protocol} ${ev.ruleRef ?? ''} ${ev.natRuleRef ?? ''} ${ev.message} ${ev.srcZone} ${ev.dstZone} ${host}`.toLowerCase();
}

/** Já rodou a limpeza de segredos de logs antigos neste banco? (chave em app_settings) */
const REDACT_MARKER = 'aws_secrets_redacted_v1';
/** Já confirmou que não sobra event_at nulo? Evita varrer a tabela toda de novo a cada boot. */
const EVENT_AT_MARKER = 'syslogs_event_at_backfilled_v1';

export class PostgresStore {
  private pool: Pool | null = null;
  private flowLive = new Map<string, { at: number; liveFrom: string; done: boolean }>();
  private flowReadyCache = new Map<string, { at: number; coveredFromMs: number | null }>();
  private flowBackfillRunning = false;
  private enabled = false;

  constructor(connectionString?: string) {
    const conn = (connectionString || process.env.DATABASE_URL || '').trim();
    if (conn) {
      this.pool = new Pool({
        connectionString: conn,
        max: 10,
        idleTimeoutMillis: 30000,
        connectionTimeoutMillis: 5000,
      });
      this.enabled = true;
    }
  }

  isEnabled(): boolean {
    return this.enabled && this.pool !== null;
  }

  private getPool(): Pool {
    if (!this.pool) {
      throw new Error('PostgreSQL pool is not initialized.');
    }
    return this.pool;
  }

  async init(): Promise<void> {
    if (!this.isEnabled()) return;

    const pool = this.getPool();
    const maxAttempts = 20;
    let lastError: unknown = null;

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      try {
        await pool.query('SELECT 1');
        lastError = null;
        break;
      } catch (err) {
        lastError = err;
        console.warn(
          `[PostgreSQL] Aguardando banco de dados (${attempt}/${maxAttempts})...`
        );
        await new Promise((resolve) => setTimeout(resolve, 1500));
      }
    }

    if (lastError) {
      throw lastError;
    }

    // Os dois backends sobem juntos e compartilham o banco: um advisory lock serializa a
    // criação do schema (CREATE ... IF NOT EXISTS concorrente pode falhar no PostgreSQL).
    const schemaClient = await pool.connect();
    try {
      await schemaClient.query('SELECT pg_advisory_lock(727001)');
      await this.ensureSchema(schemaClient);
    } finally {
      await schemaClient.query('SELECT pg_advisory_unlock(727001)').catch(() => undefined);
      schemaClient.release();
    }

    console.log('[PostgreSQL] Conectado e schema multi-vendor verificado com sucesso.');
    // Índices por IP exato para a busca de syslogs: CONCURRENTLY (não trava a ingestão), em segundo plano
    setTimeout(() => void this.ensureIpIndexes().catch(() => undefined), 5_000).unref?.();
    // Resumo de conexões dos logs já gravados: em segundo plano, sem atrasar a subida
    setTimeout(() => void this.backfillFlowRollup().catch(() => undefined), 15_000).unref?.();
  }

  private async ensureSchema(pool: PoolClient): Promise<void> {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS app_secrets (
        id TEXT PRIMARY KEY,
        session_secret TEXT NOT NULL,
        encryption_key TEXT NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'admin',
        vendors_json JSONB NOT NULL DEFAULT '["sonicwall","fortigate","aws"]'::jsonb,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      ALTER TABLE users ADD COLUMN IF NOT EXISTS vendors_json JSONB NOT NULL DEFAULT '["sonicwall","fortigate","aws"]'::jsonb;

      CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value_json JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS sites (
        id TEXT PRIMARY KEY,
        vendor TEXT NOT NULL DEFAULT 'sonicwall',
        name TEXT NOT NULL,
        location TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        connection_json JSONB NOT NULL,
        appliance_json JSONB NOT NULL,
        retention_days INTEGER NOT NULL DEFAULT 10,
        last_purge_at TIMESTAMPTZ,
        last_purged_count INTEGER NOT NULL DEFAULT 0,
        telemetry_json JSONB NOT NULL,
        alert_settings_json JSONB NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL
      );

      ALTER TABLE sites ADD COLUMN IF NOT EXISTS vendor TEXT NOT NULL DEFAULT 'sonicwall';

      CREATE TABLE IF NOT EXISTS firewall_rules (
        site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        vendor TEXT NOT NULL DEFAULT 'sonicwall',
        id TEXT NOT NULL,
        sort_order INTEGER NOT NULL DEFAULT 0,
        payload_json JSONB NOT NULL,
        PRIMARY KEY (site_id, id)
      );

      ALTER TABLE firewall_rules ADD COLUMN IF NOT EXISTS vendor TEXT NOT NULL DEFAULT 'sonicwall';

      CREATE TABLE IF NOT EXISTS nat_policies (
        site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        vendor TEXT NOT NULL DEFAULT 'sonicwall',
        id TEXT NOT NULL,
        sort_order INTEGER NOT NULL DEFAULT 0,
        payload_json JSONB NOT NULL,
        PRIMARY KEY (site_id, id)
      );

      ALTER TABLE nat_policies ADD COLUMN IF NOT EXISTS vendor TEXT NOT NULL DEFAULT 'sonicwall';

      CREATE TABLE IF NOT EXISTS syslogs (
        site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        vendor TEXT NOT NULL DEFAULT 'sonicwall',
        id TEXT NOT NULL,
        ingested_at TIMESTAMPTZ NOT NULL,
        event_timestamp TEXT NOT NULL,
        priority INTEGER NOT NULL,
        action TEXT NOT NULL,
        severity TEXT NOT NULL,
        payload_json JSONB NOT NULL,
        PRIMARY KEY (site_id, id)
      );

      ALTER TABLE syslogs ADD COLUMN IF NOT EXISTS vendor TEXT NOT NULL DEFAULT 'sonicwall';

      ALTER TABLE syslogs ADD COLUMN IF NOT EXISTS event_at TIMESTAMPTZ;
      ALTER TABLE syslogs ADD COLUMN IF NOT EXISTS search_text TEXT NOT NULL DEFAULT '';

      ALTER TABLE sites ADD COLUMN IF NOT EXISTS settings_json JSONB NOT NULL DEFAULT '{}'::jsonb;

      CREATE TABLE IF NOT EXISTS alert_records (
        site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        vendor TEXT NOT NULL,
        key TEXT NOT NULL,
        status TEXT NOT NULL,
        first_seen_at TIMESTAMPTZ NOT NULL,
        payload_json JSONB NOT NULL,
        PRIMARY KEY (site_id, key)
      );

      CREATE TABLE IF NOT EXISTS metrics (
        site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        ts TIMESTAMPTZ NOT NULL,
        payload_json JSONB NOT NULL,
        PRIMARY KEY (site_id, ts)
      );

      -- Snapshot diário da configuração. O conteúdo de cada categoria fica uma vez só por hash: dia sem
      -- mudança grava apenas a linha do índice.
      CREATE TABLE IF NOT EXISTS config_blobs (
        site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        hash TEXT NOT NULL,
        content BYTEA NOT NULL,
        PRIMARY KEY (site_id, hash)
      );

      CREATE TABLE IF NOT EXISTS config_snapshots (
        id BIGSERIAL PRIMARY KEY,
        site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        day DATE NOT NULL,
        taken_at TIMESTAMPTZ NOT NULL,
        origin TEXT NOT NULL,
        sections_json JSONB NOT NULL,
        changes_json JSONB
      );
      CREATE INDEX IF NOT EXISTS idx_config_snapshots_site ON config_snapshots (site_id, taken_at DESC);

      -- Contadores incrementais: evitam recontar a tabela de syslogs inteira (leitura de GBs em
      -- disco mecânico) na partida e após cada limpeza de retenção.
      CREATE TABLE IF NOT EXISTS syslog_counters (
        site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        action TEXT NOT NULL,
        severity TEXT NOT NULL,
        total BIGINT NOT NULL DEFAULT 0,
        PRIMARY KEY (site_id, action, severity)
      );

      CREATE TABLE IF NOT EXISTS syslog_hourly (
        site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        bucket TIMESTAMPTZ NOT NULL,
        total BIGINT NOT NULL DEFAULT 0,
        allow BIGINT NOT NULL DEFAULT 0,
        blocked BIGINT NOT NULL DEFAULT 0,
        PRIMARY KEY (site_id, bucket)
      );

      -- Resumo por hora das conexões (origem, destino, protocolo, porta, bloqueada): o Behavior de
      -- 24h/7d/30d lê daqui em vez de agrupar milhões de linhas de JSON a cada consulta.
      CREATE TABLE IF NOT EXISTS syslog_flow_hourly (
        site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        bucket TIMESTAMPTZ NOT NULL,
        src TEXT NOT NULL,
        dst TEXT NOT NULL,
        proto TEXT NOT NULL,
        port TEXT NOT NULL,
        blocked BOOLEAN NOT NULL,
        c BIGINT NOT NULL DEFAULT 0,
        bytes BIGINT NOT NULL DEFAULT 0,
        last_at TIMESTAMPTZ,
        zone TEXT,
        PRIMARY KEY (site_id, bucket, src, dst, proto, port, blocked)
      );

      -- Mesmo resumo com as dimensões dos radares de Destinos/Origens (zona, usuário, host, app)
      CREATE TABLE IF NOT EXISTS syslog_radar_hourly (
        site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        bucket TIMESTAMPTZ NOT NULL,
        src TEXT NOT NULL,
        zone TEXT NOT NULL,
        usr TEXT NOT NULL,
        dst TEXT NOT NULL,
        host TEXT NOT NULL,
        appcat TEXT NOT NULL,
        proto TEXT NOT NULL,
        port TEXT NOT NULL,
        app TEXT NOT NULL,
        blocked BOOLEAN NOT NULL,
        c BIGINT NOT NULL DEFAULT 0,
        bytes BIGINT NOT NULL DEFAULT 0,
        last_at TIMESTAMPTZ,
        PRIMARY KEY (site_id, bucket, src, zone, usr, dst, host, appcat, proto, port, app, blocked)
      );

      -- live_from: a partir de quando a ingestão alimenta o resumo; backfill_done: linhas anteriores já somadas
      CREATE TABLE IF NOT EXISTS syslog_flow_state (
        site_id TEXT PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
        live_from TIMESTAMPTZ NOT NULL,
        backfill_done BOOLEAN NOT NULL DEFAULT false,
        backfill_cursor TIMESTAMPTZ
      );

      CREATE TABLE IF NOT EXISTS syslog_stats_state (
        site_id TEXT PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
        ready_at TIMESTAMPTZ NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_sites_vendor ON sites (vendor, created_at ASC);
      CREATE INDEX IF NOT EXISTS idx_syslogs_site_event ON syslogs (site_id, event_at DESC);
      CREATE INDEX IF NOT EXISTS idx_syslogs_site_ingested ON syslogs (site_id, ingested_at DESC);
      CREATE INDEX IF NOT EXISTS idx_syslogs_site_action_ingested ON syslogs (site_id, action, ingested_at DESC);
      -- Acelera agregações por categoria (ALB, VPC Flow Logs, WAF) e relatórios excluindo eventos de sistema
      CREATE INDEX IF NOT EXISTS idx_syslogs_site_cat_event
        ON syslogs (site_id, (payload_json->>'categoryName'), event_at DESC)
        WHERE action <> 'system';
      -- Redundante: nenhuma consulta filtra a tabela por vendor sem site_id (medido: 149 MB e custo de
      -- escrita a cada log). O indice (site_id, ingested_at) ja atende.
      DROP INDEX IF EXISTS idx_syslogs_vendor_site_ingested;

      -- Tabela de logs: entra e sai muito dado. Vacuum/analyze mais cedo (2% em vez de 20%) mantem o
      -- mapa de visibilidade e as estatisticas em dia sem varreduras gigantes de uma vez.
      ALTER TABLE syslogs SET (
        autovacuum_vacuum_scale_factor = 0.02,
        autovacuum_vacuum_insert_scale_factor = 0.02,
        autovacuum_analyze_scale_factor = 0.02
      );
      -- Contadores: poucas linhas atualizadas o tempo todo. Folga na pagina permite atualizacao HOT
      -- (sem reescrever indice).
      ALTER TABLE syslog_counters SET (fillfactor = 70);
      ALTER TABLE syslog_hourly SET (fillfactor = 70);
      ALTER TABLE syslog_flow_hourly SET (fillfactor = 80);
      ALTER TABLE syslog_radar_hourly SET (fillfactor = 80);

      -- Versão 2 do resumo (inclui o radar): recomeça o backfill do zero, uma única vez
      ALTER TABLE syslog_flow_state ADD COLUMN IF NOT EXISTS version INTEGER NOT NULL DEFAULT 1;
      DO $$
      BEGIN
        IF EXISTS (SELECT 1 FROM syslog_flow_state WHERE version < 2) THEN
          TRUNCATE syslog_flow_hourly, syslog_radar_hourly;
          UPDATE syslog_flow_state SET live_from = now(), backfill_done = false, backfill_cursor = NULL, version = 2;
        END IF;
      END $$;
      ALTER TABLE syslog_flow_state ALTER COLUMN version SET DEFAULT 2;
    `);

    // Índice trigram acelera a busca textual em milhões de linhas. Requer a extensão
    // pg_trgm (inclusa na imagem oficial); sem permissão, a busca segue funcionando sem índice.
    try {
      await pool.query('CREATE EXTENSION IF NOT EXISTS pg_trgm');
      await pool.query(
        'CREATE INDEX IF NOT EXISTS idx_syslogs_search_trgm ON syslogs USING gin (search_text gin_trgm_ops)'
      );
    } catch (err) {
      console.warn(
        '[PostgreSQL] pg_trgm indisponível; busca textual em syslogs sem índice:',
        err instanceof Error ? err.message : err
      );
    }

    // Preenche event_at nas linhas antigas (migração feita uma vez). Sem o marcador, o SELECT ... IS
    // NULL abaixo varreria a tabela toda (hoje ~10M linhas) em todo boot, com o disco da EC2 sendo o
    // gargalo: é isso que deixava a subida lenta, com 3 backends enfileirados atrás do advisory lock.
    const marked = await pool.query('SELECT 1 FROM app_settings WHERE key = $1 LIMIT 1', [EVENT_AT_MARKER]);
    if (!marked.rowCount) {
      const pending = await pool.query('SELECT 1 FROM syslogs WHERE event_at IS NULL LIMIT 1');
      if (pending.rowCount) {
        await pool.query('UPDATE syslogs SET event_at = ingested_at WHERE event_at IS NULL');
      }
      await pool.query(
        `INSERT INTO app_settings (key, value_json, updated_at) VALUES ($1, 'true'::jsonb, NOW())
         ON CONFLICT (key) DO NOTHING`,
        [EVENT_AT_MARKER]
      );
    }
  }

  async loadAuthState(): Promise<{ secrets: AuthSecretsRecord | null; users: StoredUserRecord[] }> {
    const pool = this.getPool();
    const secretsRes = await pool.query<{ session_secret: string; encryption_key: string }>(
      'SELECT session_secret, encryption_key FROM app_secrets WHERE id = $1 LIMIT 1',
      ['primary']
    );
    const usersRes = await pool.query<{
      username: string;
      password_hash: string;
      role: string;
      vendors_json: FirewallVendor[] | null;
      created_at: Date;
    }>('SELECT username, password_hash, role, vendors_json, created_at FROM users ORDER BY created_at ASC');

    return {
      secrets: secretsRes.rows[0]
        ? {
            sessionSecret: secretsRes.rows[0].session_secret,
            encryptionKey: secretsRes.rows[0].encryption_key,
          }
        : null,
      users: usersRes.rows.map((r) => ({
        username: r.username,
        passwordHash: r.password_hash,
        role: r.role === 'viewer' ? 'viewer' : 'admin',
        vendors: Array.isArray(r.vendors_json) ? r.vendors_json : ['sonicwall', 'fortigate', 'aws'],
        createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
      })),
    };
  }

  async saveAuthSecrets(secrets: AuthSecretsRecord): Promise<void> {
    const pool = this.getPool();
    await pool.query(
      `
      INSERT INTO app_secrets (id, session_secret, encryption_key, updated_at)
      VALUES ($1, $2, $3, NOW())
      ON CONFLICT (id) DO NOTHING
      `,
      ['primary', secrets.sessionSecret, secrets.encryptionKey]
    );
  }

  async insertUser(user: StoredUserRecord): Promise<void> {
    const pool = this.getPool();
    await pool.query(
      `
      INSERT INTO users (username, password_hash, role, vendors_json, created_at)
      VALUES ($1, $2, $3, $4::jsonb, $5)
      ON CONFLICT (username) DO NOTHING
      `,
      [user.username, user.passwordHash, user.role, JSON.stringify(user.vendors), user.createdAt]
    );
  }

  async updateUserPassword(username: string, passwordHash: string): Promise<void> {
    const pool = this.getPool();
    await pool.query(
      'UPDATE users SET password_hash = $1 WHERE LOWER(username) = LOWER($2)',
      [passwordHash, username]
    );
  }

  async updateUserRoleAndVendors(username: string, role: 'admin' | 'viewer', vendors: FirewallVendor[]): Promise<void> {
    const pool = this.getPool();
    await pool.query(
      'UPDATE users SET role = $1, vendors_json = $2::jsonb WHERE LOWER(username) = LOWER($3)',
      [role, JSON.stringify(vendors), username]
    );
  }

  async deleteUserRecord(username: string): Promise<void> {
    const pool = this.getPool();
    await pool.query('DELETE FROM users WHERE LOWER(username) = LOWER($1)', [username]);
  }

  async hasAnySites(vendor: FirewallVendor): Promise<boolean> {
    const pool = this.getPool();
    const res = await pool.query<{ count: string }>(
      'SELECT COUNT(*)::text AS count FROM sites WHERE vendor = $1',
      [vendor]
    );
    return Number(res.rows[0]?.count || '0') > 0;
  }

  async loadStore(
    vendor: FirewallVendor,
    syslogWindow: number
  ): Promise<{
    activeSiteId: string | null;
    aiSettings: Partial<AiProviderSettings> | null;
    notificationSettings: Partial<NotificationSettings> | null;
    udpListener: Partial<UdpListenerConfig> | null;
    sites: Record<string, Partial<FirewallSiteRecord>>;
  }> {
    const pool = this.getPool();

    const [settingsRes, sitesRes, rulesRes, natsRes, alertsRes] = await Promise.all([
      pool.query<{ key: string; value_json: unknown }>(
        'SELECT key, value_json FROM app_settings WHERE key IN ($1, $2, $3, $4, $5)',
        [
          `active_site_id:${vendor}`,
          'active_site_id',
          'ai_settings',
          'notification_settings',
          `udp_listener:${vendor}`,
        ]
      ),
      pool.query<{
        id: string;
        vendor: FirewallVendor;
        name: string;
        location: string;
        notes: string;
        connection_json: FirewallSiteRecord['connection'];
        appliance_json: ApplianceMetadata;
        retention_days: number;
        last_purge_at: Date | null;
        last_purged_count: number;
        telemetry_json: TelemetrySnapshot;
        alert_settings_json: FirewallSiteRecord['alertSettings'];
        settings_json: Partial<FirewallSiteRecord> | null;
        created_at: Date;
        updated_at: Date;
      }>('SELECT * FROM sites WHERE vendor = $1 ORDER BY created_at ASC', [vendor]),
      pool.query<{ site_id: string; payload_json: FirewallRule }>(
        'SELECT site_id, payload_json FROM firewall_rules WHERE vendor = $1 ORDER BY sort_order ASC',
        [vendor]
      ),
      pool.query<{ site_id: string; payload_json: NatPolicy }>(
        'SELECT site_id, payload_json FROM nat_policies WHERE vendor = $1 ORDER BY sort_order ASC',
        [vendor]
      ),
      pool.query<{ site_id: string; payload_json: AlertRecord }>(
        'SELECT site_id, payload_json FROM alert_records WHERE vendor = $1 ORDER BY first_seen_at DESC',
        [vendor]
      ),
    ]);

    let notificationSettings: Partial<NotificationSettings> | null = null;
    let udpListener: Partial<UdpListenerConfig> | null = null;
    let activeSiteId: string | null = null;
    let legacyActiveSiteId: string | null = null;
    let aiSettings: Partial<AiProviderSettings> | null = null;
    for (const row of settingsRes.rows) {
      if (row.key === `active_site_id:${vendor}` && typeof row.value_json === 'string') {
        activeSiteId = row.value_json;
      } else if (row.key === 'active_site_id' && typeof row.value_json === 'string') {
        legacyActiveSiteId = row.value_json;
      } else if (row.key === 'ai_settings' && row.value_json && typeof row.value_json === 'object') {
        aiSettings = row.value_json as Partial<AiProviderSettings>;
      } else if (row.key === 'notification_settings' && row.value_json && typeof row.value_json === 'object') {
        notificationSettings = row.value_json as Partial<NotificationSettings>;
      } else if (row.key === `udp_listener:${vendor}` && row.value_json && typeof row.value_json === 'object') {
        udpListener = row.value_json as Partial<UdpListenerConfig>;
      }
    }
    if (!activeSiteId && vendor === 'sonicwall') {
      activeSiteId = legacyActiveSiteId;
    }

    // Apenas a janela recente de cada firewall vai para a memória; o histórico completo
    // permanece no banco e é consultado sob demanda.
    const syslogsBySite = new Map<string, SyslogEvent[]>();
    await Promise.all(
      sitesRes.rows.map(async (row) => {
        const res = await pool.query<{ payload_json: SyslogEvent }>(
          'SELECT payload_json FROM syslogs WHERE site_id = $1 ORDER BY ingested_at DESC LIMIT $2',
          [row.id, syslogWindow]
        );
        syslogsBySite.set(
          row.id,
          res.rows.map((r) => r.payload_json)
        );
      })
    );

    const alertsBySite = new Map<string, AlertRecord[]>();
    for (const a of alertsRes.rows) {
      const list = alertsBySite.get(a.site_id) || [];
      list.push(a.payload_json);
      alertsBySite.set(a.site_id, list);
    }

    const rulesBySite = new Map<string, FirewallRule[]>();
    for (const r of rulesRes.rows) {
      const list = rulesBySite.get(r.site_id) || [];
      list.push(r.payload_json);
      rulesBySite.set(r.site_id, list);
    }

    const natsBySite = new Map<string, NatPolicy[]>();
    for (const n of natsRes.rows) {
      const list = natsBySite.get(n.site_id) || [];
      list.push(n.payload_json);
      natsBySite.set(n.site_id, list);
    }

    const sites: Record<string, Partial<FirewallSiteRecord>> = {};
    for (const row of sitesRes.rows) {
      sites[row.id] = {
        ...(row.settings_json && typeof row.settings_json === 'object' ? row.settings_json : {}),
        alertRecords: alertsBySite.get(row.id) || [],
        id: row.id,
        vendor: row.vendor || vendor,
        name: row.name,
        location: row.location,
        notes: row.notes,
        connection: row.connection_json,
        appliance: row.appliance_json,
        retentionDays: row.retention_days,
        lastPurgeAt:
          row.last_purge_at instanceof Date
            ? row.last_purge_at.toISOString()
            : row.last_purge_at,
        lastPurgedCount: row.last_purged_count,
        telemetry: row.telemetry_json,
        alertSettings: row.alert_settings_json,
        rules: rulesBySite.get(row.id) || [],
        nats: natsBySite.get(row.id) || [],
        syslogs: syslogsBySite.get(row.id) || [],
        createdAt:
          row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at),
        updatedAt:
          row.updated_at instanceof Date ? row.updated_at.toISOString() : String(row.updated_at),
      };
    }

    return { activeSiteId, aiSettings, notificationSettings, udpListener, sites };
  }

  /**
   * Logs ingeridos antes da redação de segredos podem ter cabeçalhos Authorization/Cookie e tokens de URL no
   * campo "raw". Roda uma vez por banco: redige o que estiver gravado (raw, mensagem e texto de busca).
   */
  async redactStoredSecrets(): Promise<number> {
    if (!this.isEnabled()) return 0;
    const pool = this.getPool();
    const done = await pool.query('SELECT 1 FROM app_settings WHERE key = $1 LIMIT 1', [REDACT_MARKER]);
    if (done.rowCount) return 0;
    const { redactRawString, redactQuery } = await import('./awsParsers.ts');
    let total = 0;
    for (let guard = 0; guard < 2000; guard += 1) {
      const rows = await pool.query<{ site_id: string; id: string; raw: string; msg: string; st: string }>(
        `SELECT site_id, id, payload_json->>'raw' AS raw, payload_json->>'message' AS msg, search_text AS st
           FROM syslogs
          WHERE vendor = 'aws'
            AND (payload_json->>'raw' ILIKE '%"authorization"%' OR payload_json->>'raw' ILIKE '%"cookie"%'
                 OR payload_json->>'raw' ILIKE '%x-sentry-auth%' OR payload_json->>'raw' ~* '[?&;](token|key|pass|pwd|secret|auth|sig|session|cred|code|otp|bearer)[a-z_]*=[^&"\s]'
                 OR search_text ~* '[?&;](token|key|pass|pwd|secret|auth|sig|session|cred|code|otp|bearer)[a-z_]*=[^&"\s]')
            AND payload_json->>'raw' NOT LIKE '%[redigido]%'
          LIMIT 2000`
      );
      if (rows.rows.length === 0) break;
      const siteIds: string[] = [];
      const ids: string[] = [];
      const raws: string[] = [];
      const msgs: string[] = [];
      const sts: string[] = [];
      for (const r of rows.rows) {
        siteIds.push(r.site_id);
        ids.push(r.id);
        const raw = redactRawString(r.raw ?? '');
        // garante que a linha saia do filtro mesmo quando só a query estava em risco
        raws.push(raw.includes('[redigido]') ? raw : `${raw} [redigido]`);
        msgs.push(redactQuery(r.msg ?? ''));
        sts.push(redactQuery(r.st ?? ''));
      }
      await pool.query(
        `UPDATE syslogs s
            SET payload_json = jsonb_set(jsonb_set(s.payload_json, '{raw}', to_jsonb(v.raw)), '{message}', to_jsonb(v.msg)),
                search_text = v.st
           FROM (SELECT unnest($1::text[]) AS site_id, unnest($2::text[]) AS id, unnest($3::text[]) AS raw,
                        unnest($4::text[]) AS msg, unnest($5::text[]) AS st) v
          WHERE s.site_id = v.site_id AND s.id = v.id`,
        [siteIds, ids, raws, msgs, sts]
      );
      total += rows.rows.length;
    }
    await pool.query(
      `INSERT INTO app_settings (key, value_json, updated_at) VALUES ($1, $2::jsonb, NOW())
       ON CONFLICT (key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = NOW()`,
      [REDACT_MARKER, JSON.stringify({ rows: total, at: new Date().toISOString() })]
    );
    return total;
  }

  async loadSharedAiSettings(): Promise<Partial<AiProviderSettings> | null> {
    if (!this.isEnabled()) return null;
    const res = await this.getPool().query<{ value_json: unknown }>(
      'SELECT value_json FROM app_settings WHERE key = $1 LIMIT 1',
      ['ai_settings']
    );
    const val = res.rows[0]?.value_json;
    return val && typeof val === 'object' ? (val as Partial<AiProviderSettings>) : null;
  }

  async saveSharedAiSettings(aiSettings: AiProviderSettings): Promise<void> {
    if (!this.isEnabled()) return;
    await this.getPool().query(
      `
      INSERT INTO app_settings (key, value_json, updated_at)
      VALUES ($1, $2::jsonb, NOW())
      ON CONFLICT (key) DO UPDATE SET
        value_json = EXCLUDED.value_json,
        updated_at = NOW()
      `,
      ['ai_settings', JSON.stringify(aiSettings)]
    );
  }

  async loadSharedSetting<T>(key: string): Promise<T | null> {
    if (!this.isEnabled()) return null;
    const res = await this.getPool().query<{ value_json: unknown }>(
      'SELECT value_json FROM app_settings WHERE key = $1 LIMIT 1',
      [key]
    );
    const val = res.rows[0]?.value_json;
    return val && typeof val === 'object' ? (val as T) : null;
  }

  async saveSharedSetting(key: string, value: unknown): Promise<void> {
    if (!this.isEnabled()) return;
    await this.getPool().query(
      `
      INSERT INTO app_settings (key, value_json, updated_at)
      VALUES ($1, $2::jsonb, NOW())
      ON CONFLICT (key) DO UPDATE SET
        value_json = EXCLUDED.value_json,
        updated_at = NOW()
      `,
      [key, JSON.stringify(value)]
    );
  }

  /**
   * Persiste configuração, sites e (quando marcados) políticas e alertas.
   * Syslogs NÃO passam por aqui: são gravados de forma incremental por insertSyslogs.
   */
  async saveFullStore(
    vendor: FirewallVendor,
    store: DataStore,
    dirtyPolicySiteIds?: Set<string>,
    dirtyAlertSiteIds?: Set<string>
  ): Promise<void> {
    if (!this.isEnabled()) return;
    const pool = this.getPool();
    const client = await pool.connect();

    const upsertSetting = (key: string, value: unknown) =>
      client.query(
        `
        INSERT INTO app_settings (key, value_json, updated_at)
        VALUES ($1, $2::jsonb, NOW())
        ON CONFLICT (key) DO UPDATE SET
          value_json = EXCLUDED.value_json,
          updated_at = NOW()
        `,
        [key, JSON.stringify(value)]
      );

    try {
      await client.query('BEGIN');

      await upsertSetting(`active_site_id:${vendor}`, store.activeSiteId);
      if (store.udpListener) {
        await upsertSetting(`udp_listener:${vendor}`, store.udpListener);
      }

      const siteIds = Object.keys(store.sites);
      if (siteIds.length > 0) {
        await client.query('DELETE FROM sites WHERE vendor = $1 AND NOT (id = ANY($2::text[]))', [
          vendor,
          siteIds,
        ]);
      } else {
        await client.query('DELETE FROM sites WHERE vendor = $1', [vendor]);
      }

      for (const site of Object.values(store.sites)) {
        const settingsJson = {
          autoSyncMinutes: site.autoSyncMinutes,
          lastSyncAttemptAt: site.lastSyncAttemptAt,
          lastSyncError: site.lastSyncError,
          consecutiveSyncFailures: site.consecutiveSyncFailures,
          configChanges: site.configChanges,
          hitsObservedSince: site.hitsObservedSince,
          branding: site.branding,
        };
        await client.query(
          `
          INSERT INTO sites (
            id, vendor, name, location, notes, connection_json, appliance_json,
            retention_days, last_purge_at, last_purged_count,
            telemetry_json, alert_settings_json, settings_json, created_at, updated_at
          )
          VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, $10, $11::jsonb, $12::jsonb, $13::jsonb, $14, $15)
          ON CONFLICT (id) DO UPDATE SET
            vendor = EXCLUDED.vendor,
            name = EXCLUDED.name,
            location = EXCLUDED.location,
            notes = EXCLUDED.notes,
            connection_json = EXCLUDED.connection_json,
            appliance_json = EXCLUDED.appliance_json,
            retention_days = EXCLUDED.retention_days,
            last_purge_at = EXCLUDED.last_purge_at,
            last_purged_count = EXCLUDED.last_purged_count,
            telemetry_json = EXCLUDED.telemetry_json,
            alert_settings_json = EXCLUDED.alert_settings_json,
            settings_json = EXCLUDED.settings_json,
            updated_at = EXCLUDED.updated_at
          `,
          [
            site.id,
            vendor,
            site.name,
            site.location,
            site.notes,
            JSON.stringify(site.connection),
            JSON.stringify(site.appliance),
            site.retentionDays,
            site.lastPurgeAt,
            site.lastPurgedCount,
            JSON.stringify(site.telemetry),
            JSON.stringify(site.alertSettings),
            JSON.stringify(settingsJson),
            site.createdAt,
            site.updatedAt,
          ]
        );

        const syncPolicies = !dirtyPolicySiteIds || dirtyPolicySiteIds.has(site.id);
        if (syncPolicies) {
          await client.query('DELETE FROM firewall_rules WHERE site_id = $1 AND vendor = $2', [
            site.id,
            vendor,
          ]);
          const chunkSize = 500;
          for (let i = 0; i < site.rules.length; i += chunkSize) {
            const chunk = site.rules.slice(i, i + chunkSize);
            const values: unknown[] = [];
            const placeholders: string[] = [];
            chunk.forEach((rule, idx) => {
              const offset = idx * 5;
              placeholders.push(
                `($${offset + 1}, $${offset + 2}, $${offset + 3}, $${offset + 4}, $${offset + 5}::jsonb)`
              );
              values.push(site.id, vendor, rule.id, i + idx, JSON.stringify(rule));
            });
            await client.query(
              `INSERT INTO firewall_rules (site_id, vendor, id, sort_order, payload_json) VALUES ${placeholders.join(', ')} ON CONFLICT (site_id, id) DO UPDATE SET sort_order = EXCLUDED.sort_order, payload_json = EXCLUDED.payload_json`,
              values
            );
          }

          await client.query('DELETE FROM nat_policies WHERE site_id = $1 AND vendor = $2', [
            site.id,
            vendor,
          ]);
          for (let i = 0; i < site.nats.length; i += chunkSize) {
            const chunk = site.nats.slice(i, i + chunkSize);
            const values: unknown[] = [];
            const placeholders: string[] = [];
            chunk.forEach((nat, idx) => {
              const offset = idx * 5;
              placeholders.push(
                `($${offset + 1}, $${offset + 2}, $${offset + 3}, $${offset + 4}, $${offset + 5}::jsonb)`
              );
              values.push(site.id, vendor, nat.id, i + idx, JSON.stringify(nat));
            });
            await client.query(
              `INSERT INTO nat_policies (site_id, vendor, id, sort_order, payload_json) VALUES ${placeholders.join(', ')} ON CONFLICT (site_id, id) DO UPDATE SET sort_order = EXCLUDED.sort_order, payload_json = EXCLUDED.payload_json`,
              values
            );
          }
        }

        const syncAlerts = !dirtyAlertSiteIds || dirtyAlertSiteIds.has(site.id);
        if (syncAlerts) {
          await client.query('DELETE FROM alert_records WHERE site_id = $1', [site.id]);
          const chunkSize = 200;
          for (let i = 0; i < site.alertRecords.length; i += chunkSize) {
            const chunk = site.alertRecords.slice(i, i + chunkSize);
            const values: unknown[] = [];
            const placeholders: string[] = [];
            chunk.forEach((rec, idx) => {
              const offset = idx * 6;
              placeholders.push(
                `($${offset + 1}, $${offset + 2}, $${offset + 3}, $${offset + 4}, $${offset + 5}, $${offset + 6}::jsonb)`
              );
              values.push(site.id, vendor, rec.key, rec.status, rec.firstSeenAt, JSON.stringify(rec));
            });
            await client.query(
              `INSERT INTO alert_records (site_id, vendor, key, status, first_seen_at, payload_json) VALUES ${placeholders.join(', ')} ON CONFLICT (site_id, key) DO UPDATE SET status = EXCLUDED.status, payload_json = EXCLUDED.payload_json`,
              values
            );
          }
        }
      }

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  /** Gravação incremental (append-only) de novos eventos. */
  async insertSyslogs(
    siteId: string,
    vendor: FirewallVendor,
    events: SyslogEvent[],
    resolveEventTimeMs: EventTimeResolver
  ): Promise<void> {
    if (!this.isEnabled() || events.length === 0) return;
    const pool = this.getPool();
    const flowState = await this.ensureFlowLive(siteId);
    const chunkSize = 500;
    for (let i = 0; i < events.length; i += chunkSize) {
      const chunk = events.slice(i, i + chunkSize);
      const values: unknown[] = [];
      const placeholders: string[] = [];
      chunk.forEach((ev, idx) => {
        const o = idx * 11;
        placeholders.push(
          `($${o + 1}, $${o + 2}, $${o + 3}, $${o + 4}, $${o + 5}, $${o + 6}, $${o + 7}, $${o + 8}, $${o + 9}, $${o + 10}, $${o + 11}::jsonb)`
        );
        values.push(
          siteId,
          vendor,
          ev.id,
          ev.ingestedAt || new Date().toISOString(),
          new Date(resolveEventTimeMs(ev)).toISOString(),
          ev.timestamp,
          ev.priority,
          ev.action,
          ev.severity,
          buildSyslogSearchText(ev),
          JSON.stringify(ev)
        );
      });
      // Mesma transação, ordem fixa: (1) insere e soma os contadores por ação/severidade;
      // (2) soma a tabela por hora com o que o passo 1 devolveu. Duplicados não contam.
      await this.withTransaction(async (client) => {
        const res = await client.query<{ hourly: Array<{ b: string; total: number; allow: number; blocked: number }> }>(
          `WITH ins AS (
             INSERT INTO syslogs (site_id, vendor, id, ingested_at, event_at, event_timestamp, priority, action, severity, search_text, payload_json)
             VALUES ${placeholders.join(', ')}
             ON CONFLICT (site_id, id) DO NOTHING
             RETURNING action, severity, event_at, ingested_at, payload_json
           ), c AS (
             SELECT action, severity, COUNT(*) AS n FROM ins GROUP BY 1, 2
           ), uc AS (
             INSERT INTO syslog_counters (site_id, action, severity, total)
             SELECT $1::text, action, severity, n FROM c ORDER BY action, severity
             ON CONFLICT (site_id, action, severity) DO UPDATE SET total = syslog_counters.total + EXCLUDED.total
             RETURNING 1
           ), h AS (
             SELECT date_trunc('hour', event_at) AS b,
                    COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE action = 'allow') AS allow,
                    COUNT(*) FILTER (WHERE action IN ('drop', 'deny', 'reset')) AS blocked
             FROM ins WHERE event_at IS NOT NULL GROUP BY 1
           ), fl AS (
             SELECT ${FLOW_SELECT}
               FROM ins
              WHERE event_at IS NOT NULL AND ${FLOW_WHERE}
                AND ($${values.length + 1}::boolean OR ingested_at >= $${values.length + 2}::timestamptz)
              GROUP BY 1, 2, 3, 4, 5, 6
           ), uf AS (
             INSERT INTO syslog_flow_hourly (site_id, bucket, src, dst, proto, port, blocked, c, bytes, last_at, zone)
             SELECT $1::text, b, src, dst, proto, port, blk, c, bytes, last_at, zone FROM fl
              ORDER BY b, src, dst, proto, port, blk
             ${FLOW_UPSERT}
             RETURNING 1
           ), rl AS (
             SELECT ${RADAR_SELECT}
               FROM ins
              WHERE event_at IS NOT NULL AND ${FLOW_WHERE}
                AND ($${values.length + 1}::boolean OR ingested_at >= $${values.length + 2}::timestamptz)
              GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
           ), ur AS (
             INSERT INTO syslog_radar_hourly (site_id, bucket, src, zone, usr, dst, host, appcat, proto, port, app, blocked, c, bytes, last_at)
             SELECT $1::text, ${RADAR_COLS}, c, bytes, last_at FROM rl
              ORDER BY ${RADAR_COLS}
             ${RADAR_UPSERT}
             RETURNING 1
           )
           SELECT COALESCE(json_agg(h), '[]'::json) AS hourly FROM h`,
          [...values, flowState.done, flowState.liveFrom]
        );
        await this.applyHourly(client, siteId, res.rows[0]?.hourly ?? [], 1);
      });
    }
  }

  /** Executa fn numa transação; repete (algumas vezes) se o banco abortar por deadlock/serialização. */
  private async withTransaction<T>(fn: (client: PoolClient) => Promise<T>): Promise<T> {
    for (let attempt = 1; ; attempt += 1) {
      const client = await this.getPool().connect();
      try {
        await client.query('BEGIN');
        const out = await fn(client);
        await client.query('COMMIT');
        return out;
      } catch (err) {
        await client.query('ROLLBACK').catch(() => undefined);
        const code = (err as { code?: string }).code;
        if ((code === '40P01' || code === '40001') && attempt < 4) {
          await new Promise((resolve) => setTimeout(resolve, 100 * attempt));
          continue;
        }
        throw err;
      } finally {
        client.release();
      }
    }
  }

  /**
   * Soma (ou subtrai, com sign = -1) as contagens por hora. Sempre roda DEPOIS dos contadores por
   * ação/severidade e em ordem de bucket: com essa ordem fixa em todo o código não há deadlock.
   */
  private async applyHourly(
    client: PoolClient,
    siteId: string,
    rows: Array<{ b: string; total: number | string; allow: number | string; blocked: number | string }>,
    sign: 1 | -1
  ): Promise<void> {
    if (rows.length === 0) return;
    await client.query(
      `INSERT INTO syslog_hourly (site_id, bucket, total, allow, blocked)
       SELECT $1::text, b, t, a, k FROM unnest($2::timestamptz[], $3::bigint[], $4::bigint[], $5::bigint[]) AS u(b, t, a, k)
       ORDER BY b
       ON CONFLICT (site_id, bucket) DO UPDATE SET
         total = syslog_hourly.total + EXCLUDED.total,
         allow = syslog_hourly.allow + EXCLUDED.allow,
         blocked = syslog_hourly.blocked + EXCLUDED.blocked`,
      [
        siteId,
        rows.map((r) => r.b),
        rows.map((r) => sign * Number(r.total)),
        rows.map((r) => sign * Number(r.allow)),
        rows.map((r) => sign * Number(r.blocked)),
      ]
    );
  }

  async deleteSyslogs(siteId: string): Promise<void> {
    if (!this.isEnabled()) return;
    const client = await this.getPool().connect();
    try {
      await client.query('BEGIN');
      await client.query('DELETE FROM syslogs WHERE site_id = $1', [siteId]);
      await client.query('DELETE FROM syslog_counters WHERE site_id = $1', [siteId]);
      await client.query('DELETE FROM syslog_hourly WHERE site_id = $1', [siteId]);
      await client.query('DELETE FROM syslog_flow_hourly WHERE site_id = $1', [siteId]);
      await client.query('DELETE FROM syslog_radar_hourly WHERE site_id = $1', [siteId]);
      await client.query(
        `UPDATE syslog_flow_state SET live_from = now(), backfill_done = true WHERE site_id = $1`,
        [siteId]
      );
      await client.query('COMMIT');
      this.flowLive.delete(siteId);
      this.flowReadyCache.delete(siteId);
    } catch (err) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  /**
   * Remove, em lotes, os eventos mais antigos que o corte (e, se configurado, o excedente do teto
   * de linhas). Cada lote atualiza os contadores no mesmo comando e cede o disco entre lotes,
   * para uma limpeza grande não travar a ingestão nem a interface em disco mecânico.
   */
  async purgeSyslogs(siteId: string, cutoffIso: string, maxRows = 0): Promise<number> {
    if (!this.isEnabled()) return 0;
    const pool = this.getPool();
    let purged = await this.purgeInBatches(siteId, cutoffIso);
    if (maxRows > 0) {
      const edge = await pool.query<{ ingested_at: Date }>(
        `SELECT ingested_at FROM syslogs WHERE site_id = $1 ORDER BY ingested_at DESC OFFSET $2 LIMIT 1`,
        [siteId, maxRows]
      );
      if (edge.rows[0]) {
        purged += await this.purgeInBatches(siteId, new Date(edge.rows[0].ingested_at).toISOString());
      }
    }
    await pool.query(
      `DELETE FROM syslog_hourly WHERE site_id = $1 AND bucket < now() - interval '100 hours'`,
      [siteId]
    );
    // Resumo de conexões acompanha a retenção dos logs (horas totalmente fora do corte)
    const oldest = await pool.query<{ t: Date | null }>(
      'SELECT ingested_at AS t FROM syslogs WHERE site_id = $1 ORDER BY ingested_at ASC LIMIT 1',
      [siteId]
    );
    const edgeMs = oldest.rows[0]?.t ? new Date(oldest.rows[0].t).getTime() : Date.parse(cutoffIso);
    if (Number.isFinite(edgeMs)) {
      for (const table of ['syslog_flow_hourly', 'syslog_radar_hourly']) {
        await pool.query(
          `DELETE FROM ${table} WHERE site_id = $1 AND bucket < date_trunc('hour', $2::timestamptz)`,
          [siteId, new Date(edgeMs).toISOString()]
        );
      }
    }
    return purged;
  }

  private async purgeInBatches(siteId: string, cutoffIso: string): Promise<number> {
    const BATCH = 10_000;
    let total = 0;
    for (;;) {
      const n = await this.withTransaction(async (client) => {
        const res = await client.query<{
          n: string;
          hourly: Array<{ b: string; total: number; allow: number; blocked: number }>;
        }>(
          `WITH del AS (
             DELETE FROM syslogs
             WHERE ctid = ANY (ARRAY(
               SELECT ctid FROM syslogs WHERE site_id = $1 AND ingested_at < $2::timestamptz LIMIT $3
             ))
             RETURNING action, severity, event_at
           ), c AS (
             SELECT action, severity, COUNT(*) AS n FROM del GROUP BY 1, 2
           ), uc AS (
             -- UPSERT negativo (e não UPDATE): se o cálculo inicial dos contadores ainda estiver em
             -- andamento e a linha não existir, o decremento não pode se perder.
             INSERT INTO syslog_counters (site_id, action, severity, total)
             SELECT $1::text, action, severity, -n FROM c ORDER BY action, severity
             ON CONFLICT (site_id, action, severity) DO UPDATE SET total = syslog_counters.total + EXCLUDED.total
             RETURNING 1
           ), h AS (
             SELECT date_trunc('hour', event_at) AS b,
                    COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE action = 'allow') AS allow,
                    COUNT(*) FILTER (WHERE action IN ('drop', 'deny', 'reset')) AS blocked
             FROM del WHERE event_at IS NOT NULL AND event_at >= now() - interval '100 hours' GROUP BY 1
           )
           SELECT (SELECT COUNT(*) FROM del)::text AS n,
                  (SELECT COALESCE(json_agg(h), '[]'::json) FROM h) AS hourly`,
          [siteId, cutoffIso, BATCH]
        );
        await this.applyHourly(client, siteId, res.rows[0]?.hourly ?? [], -1);
        return Number(res.rows[0]?.n ?? 0);
      });
      total += n;
      if (n < BATCH) break;
      // Respira entre lotes: deixa a ingestão e as consultas usarem o disco
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    return total;
  }

  async querySyslogs(
    siteId: string,
    q: SyslogQuery
  ): Promise<{ matched: number | null; matchedCapped: boolean; events: SyslogEvent[]; nextCursor: string | null }> {
    const pool = this.getPool();
    const { where, params, baseCount } = buildSyslogWhere(siteId, q);
    const whereSql = where.join(' AND ');
    const timeoutMs = Math.max(1000, Number(process.env.SYSLOG_SEARCH_TIMEOUT_MS) || 20_000);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      // Teto de tempo so desta consulta: uma busca pesada nao segura o disco de todo o sistema
      await client.query(`SET LOCAL statement_timeout = ${Math.floor(timeoutMs)}`);
      // Contagem (até CAP+1) só quando pedida: a tela busca a página primeiro e conta à parte.
      let counted: number | null = null;
      if (!q.skipCount) {
        const countRes = await client.query<{ count: string }>(
          `SELECT COUNT(*)::text AS count FROM (SELECT 1 FROM syslogs WHERE ${whereSql} LIMIT ${SYSLOG_COUNT_CAP + 1}) c`,
          params
        );
        counted = Number(countRes.rows[0]?.count || '0');
      }
      // Com cursor não há OFFSET: a página começa logo após a última linha vista (custo constante).
      // Pede uma linha a mais que o limite só para saber se existe próxima página.
      const pageParams = [...params, q.limit + 1, q.cursor ? 0 : q.offset];
      const pageTail = `LIMIT $${params.length + 1} OFFSET $${params.length + 2}`;
      const pageSql = `SELECT payload_json, ingested_at, id FROM syslogs WHERE ${whereSql} ORDER BY ingested_at DESC, id DESC ${pageTail}`;
      type PageRow = { payload_json: SyslogEvent; ingested_at: Date; id: string };
      let rowsRes: { rows: PageRow[] } | null = null;

      // Muitas correspondencias (filtro comum): percorrer o indice de tempo e parar ao juntar a pagina
      // e muito mais barato que varrer a tabela inteira e ordenar. O planejador subestima esses
      // filtros (nao tem estatistica sobre o JSON) e escolhe a varredura; entao, so nesta transacao e
      // dentro de um savepoint, orientamos o plano para o indice. Se a estimativa estiver errada
      // (poucas correspondencias no trecho recente), o tempo curto estoura e cai no caminho padrao.
      // Poucas correspondencias: o indice de texto (trigram) e o caminho certo e o planejador o escolhe.
      let useFastPage = false;
      if (where.length > baseCount && (counted === null || counted >= SYSLOG_FAST_PAGE_MIN_COUNT)) {
        // Sondagem barata: quantas das linhas mais recentes passam pelo filtro? Se for uma fracao
        // grande, a pagina enche logo no inicio do indice de tempo.
        const probe = await client.query<{ n: string }>(
          `SELECT COUNT(*)::text AS n FROM (
             SELECT payload_json, action, severity, search_text FROM syslogs
             WHERE ${where.slice(0, baseCount).join(' AND ')} ORDER BY ingested_at DESC LIMIT ${SYSLOG_PROBE_ROWS}
           ) t WHERE ${where.slice(baseCount).join(' AND ')}`,
          params
        );
        useFastPage = Number(probe.rows[0]?.n ?? 0) >= SYSLOG_PROBE_MIN_MATCHES;
      }
      if (useFastPage) {
        await client.query('SAVEPOINT fast_page');
        try {
          await client.query(`SET LOCAL statement_timeout = ${SYSLOG_FAST_PAGE_TIMEOUT_MS}`);
          await client.query('SET LOCAL enable_seqscan = off');
          await client.query('SET LOCAL enable_bitmapscan = off');
          await client.query('SET LOCAL enable_sort = off');
          rowsRes = await client.query<PageRow>(pageSql, pageParams);
          await client.query('RELEASE SAVEPOINT fast_page');
          await client.query('SET LOCAL enable_seqscan = on');
          await client.query('SET LOCAL enable_bitmapscan = on');
          await client.query('SET LOCAL enable_sort = on');
          await client.query(`SET LOCAL statement_timeout = ${Math.floor(timeoutMs)}`);
        } catch (err) {
          if ((err as { code?: string }).code !== '57014') throw err;
          // Estimativa errada: volta ao caminho padrao (o rollback desfaz os SET LOCAL acima)
          await client.query('ROLLBACK TO SAVEPOINT fast_page');
          rowsRes = null;
        }
      }
      if (!rowsRes) rowsRes = await client.query<PageRow>(pageSql, pageParams);
      await client.query('COMMIT');
      const hasMore = rowsRes.rows.length > q.limit;
      const rows = hasMore ? rowsRes.rows.slice(0, q.limit) : rowsRes.rows;
      const last = rows[rows.length - 1];
      return {
        matched: counted === null ? null : Math.min(counted, SYSLOG_COUNT_CAP),
        matchedCapped: counted !== null && counted > SYSLOG_COUNT_CAP,
        events: rows.map((r) => r.payload_json),
        nextCursor: hasMore && last ? encodeSyslogCursor(new Date(last.ingested_at).toISOString(), last.id) : null,
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => undefined);
      if ((err as { code?: string }).code === '57014') throw new SyslogSearchTimeoutError(timeoutMs);
      throw err;
    } finally {
      client.release();
    }
  }

  /** Só a contagem (até CAP+1) de uma busca, para a tela preencher depois de mostrar a página. */
  async countSyslogs(siteId: string, q: Omit<SyslogQuery, 'limit' | 'offset' | 'cursor'>): Promise<{ matched: number; matchedCapped: boolean }> {
    const { where, params } = buildSyslogWhere(siteId, q);
    const timeoutMs = Math.max(1000, Number(process.env.SYSLOG_SEARCH_TIMEOUT_MS) || 20_000);
    const client = await this.getPool().connect();
    try {
      await client.query('BEGIN');
      await client.query(`SET LOCAL statement_timeout = ${Math.floor(timeoutMs)}`);
      const res = await client.query<{ count: string }>(
        `SELECT COUNT(*)::text AS count FROM (SELECT 1 FROM syslogs WHERE ${where.join(' AND ')} LIMIT ${SYSLOG_COUNT_CAP + 1}) c`,
        params
      );
      await client.query('COMMIT');
      const counted = Number(res.rows[0]?.count || '0');
      return { matched: Math.min(counted, SYSLOG_COUNT_CAP), matchedCapped: counted > SYSLOG_COUNT_CAP };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => undefined);
      if ((err as { code?: string }).code === '57014') throw new SyslogSearchTimeoutError(timeoutMs);
      throw err;
    } finally {
      client.release();
    }
  }

  async querySyslogsSince(
    siteId: string,
    sinceIso: string,
    ip?: string | string[],
    limit = 50_000,
    options: { rawContains?: string } = {}
  ): Promise<SyslogEvent[]> {
    const pool = this.getPool();
    const where: string[] = ['site_id = $1', 'event_at >= $2'];
    const params: unknown[] = [siteId, sinceIso];
    // Um ou varios termos (IPs): basta casar com qualquer um (OR de LIKE usa o indice trigram)
    const terms = (Array.isArray(ip) ? ip : ip ? [ip] : []).map((t) => t.trim()).filter(Boolean).slice(0, 10);
    if (terms.length > 0) {
      const likes = terms.map((t) => {
        const escaped = t.toLowerCase().replace(/[\\%_]/g, (c) => `\\${c}`);
        params.push(`%${escaped}%`);
        return `search_text LIKE $${params.length}`;
      });
      where.push(likes.length === 1 ? likes[0] : `(${likes.join(' OR ')})`);
    }
    // Nome de destino sem IP: eventos novos tem o nome no texto de busca (indice); os antigos so no
    // texto original do log. O periodo (event_at) limita a leitura e o tempo maximo protege o disco.
    const rawNeedle = (options.rawContains ?? '').trim().toLowerCase();
    if (rawNeedle) {
      const escaped = rawNeedle.replace(/[\\%_]/g, (c) => `\\${c}`);
      params.push(`%${escaped}%`);
      where.push(`(search_text LIKE $${params.length} OR LOWER(payload_json->>'raw') LIKE $${params.length})`);
    }
    params.push(limit);
    const timeoutMs = Math.max(1000, Number(process.env.SYSLOG_SEARCH_TIMEOUT_MS) || 20_000);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      // Mesmo teto de tempo da busca de syslogs: uma consulta pesada nao segura o disco de todos
      await client.query(`SET LOCAL statement_timeout = ${Math.floor(timeoutMs)}`);
      const res = await client.query<{ payload_json: SyslogEvent }>(
        `SELECT payload_json FROM syslogs WHERE ${where.join(' AND ')} ORDER BY event_at DESC LIMIT $${params.length}`,
        params
      );
      await client.query('COMMIT');
      return res.rows.map((r) => r.payload_json);
    } catch (err) {
      await client.query('ROLLBACK').catch(() => undefined);
      if ((err as { code?: string }).code === '57014') throw new SyslogSearchTimeoutError(timeoutMs);
      throw err;
    } finally {
      client.release();
    }
  }

  /** Eventos que podem gerar alerta (sem o log cru), para completar a janela de alertas na partida. */
  async loadAlertEvents(siteId: string, sinceIso: string, botnetSinceIso: string, limit = 100_000): Promise<SyslogEvent[]> {
    const client = await this.getPool().connect();
    const slim = "payload_json - 'raw' - 'meta' AS ev";
    try {
      await client.query('BEGIN');
      // Em disco lento a primeira leitura passa de 40 s; roda em segundo plano e não segura a API
      await client.query('SET LOCAL statement_timeout = 180000');
      const recent = await client.query<{ ev: SyslogEvent }>(
        `SELECT ${slim} FROM syslogs
          WHERE site_id = $1 AND ingested_at >= $2 AND (action IN ('drop', 'deny', 'reset') OR priority <= 3)
            AND payload_json->>'message' NOT ILIKE 'web site access denied%'
          ORDER BY ingested_at DESC LIMIT $3`,
        [siteId, sinceIso, limit]
      );
      const botnet = await client.query<{ ev: SyslogEvent }>(
        `SELECT ${slim} FROM syslogs WHERE site_id = $1 AND ingested_at >= $2 AND search_text LIKE '%botnet%'`,
        [siteId, botnetSinceIso]
      );
      await client.query('COMMIT');
      const byId = new Map([...recent.rows, ...botnet.rows].map((r) => [r.ev.id, r.ev]));
      return [...byId.values()];
    } catch (err) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  /** Agregação para o relatório de acessos (delegada para dbAggregations). */
  async aggregateAccess(
    siteId: string,
    sinceIso: string,
    groupLimit = 60_000,
    timeoutOverrideMs?: number
  ) {
    return aggregateAccessDb(this.getPool(), siteId, sinceIso, groupLimit, timeoutOverrideMs);
  }

  /** Conexões agregadas sobre todo o período para o Behavior. */
  async aggregateBehavior(siteId: string, sinceIso: string, groupLimit = 100_000) {
    return aggregateBehaviorDb(this.getPool(), siteId, sinceIso, groupLimit);
  }

  /** Atividade por hora do dia para o relógio do Behavior (null se estourou o tempo). */
  async aggregateHourOfDay(siteId: string, sinceIso: string, tzOffsetMin: number) {
    return aggregateHourOfDayDb(this.getPool(), siteId, sinceIso, tzOffsetMin);
  }

  // ---------------------------------------------------------------------------
  // Resumo por hora das conexões (syslog_flow_hourly)
  // ---------------------------------------------------------------------------

  /** Marca, uma vez por firewall, o instante em que a ingestão passou a alimentar o resumo. */
  private async ensureIpIndexes(): Promise<void> {
    const pool = this.getPool();
    const lock = await pool.connect();
    try {
      const got = await lock.query<{ ok: boolean }>('SELECT pg_try_advisory_lock(727004) AS ok');
      if (!got.rows[0]?.ok) return;
      try {
        for (const field of ['srcIp', 'dstIp']) {
          const name = `idx_syslogs_site_${field.toLowerCase()}_ingested`;
          // índice inválido de uma tentativa interrompida: refaz
          const bad = await pool.query(
            `SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = $1 AND NOT i.indisvalid`,
            [name]
          );
          if (bad.rows.length > 0) await pool.query(`DROP INDEX CONCURRENTLY IF EXISTS ${name}`);
          const started = Date.now();
          const exists = await pool.query('SELECT 1 FROM pg_class WHERE relname = $1', [name]);
          if (exists.rows.length > 0) continue;
          await pool.query(
            `CREATE INDEX CONCURRENTLY IF NOT EXISTS ${name} ON syslogs (site_id, (payload_json->>'${field}'), ingested_at DESC, id DESC)`
          );
          console.log(`[PostgreSQL] Índice ${name} criado (${Math.round((Date.now() - started) / 1000)} s).`);
        }
      } finally {
        await lock.query('SELECT pg_advisory_unlock(727004)').catch(() => undefined);
      }
    } catch (err) {
      console.warn('[PostgreSQL] Índices por IP não criados:', err instanceof Error ? err.message : err);
    } finally {
      lock.release();
    }
  }

  /**
   * Enquanto o backfill não termina, a ingestão só soma ao resumo os eventos com ingested_at >= live_from;
   * os anteriores (chegando atrasados) ficam para o backfill. Assim nenhum evento é contado duas vezes.
   */
  private async ensureFlowLive(siteId: string): Promise<{ liveFrom: string; done: boolean }> {
    const hit = this.flowLive.get(siteId);
    if (hit && (hit.done || Date.now() - hit.at < 30_000)) return hit;
    const pool = this.getPool();
    await pool.query(
      `INSERT INTO syslog_flow_state (site_id, live_from) VALUES ($1, now()) ON CONFLICT (site_id) DO NOTHING`,
      [siteId]
    );
    const r = await pool.query<{ live_from: Date; backfill_done: boolean }>(
      'SELECT live_from, backfill_done FROM syslog_flow_state WHERE site_id = $1',
      [siteId]
    );
    const state = {
      at: Date.now(),
      liveFrom: new Date(r.rows[0]?.live_from ?? Date.now()).toISOString(),
      done: Boolean(r.rows[0]?.backfill_done),
    };
    this.flowLive.set(siteId, state);
    return state;
  }

  /**
   * Desde quando o resumo está completo para este firewall: -Infinity com o backfill concluído;
   * durante o backfill, a hora até onde ele já chegou (ele anda do mais novo para o mais antigo).
   * null se o resumo ainda não existe. Cache de 30 s.
   */
  async flowRollupCoveredFrom(siteId: string): Promise<number | null> {
    if (!this.isEnabled()) return null;
    const hit = this.flowReadyCache.get(siteId);
    if (hit && (hit.coveredFromMs === -Infinity || Date.now() - hit.at < 30_000)) return hit.coveredFromMs;
    const r = await this.getPool().query<{ backfill_done: boolean; backfill_cursor: Date | null; live_from: Date }>(
      'SELECT backfill_done, backfill_cursor, live_from FROM syslog_flow_state WHERE site_id = $1',
      [siteId]
    );
    const row = r.rows[0];
    let coveredFromMs: number | null = null;
    if (row?.backfill_done) coveredFromMs = -Infinity;
    else if (row) {
      // a hora do cursor pode estar só parcialmente somada: conta a partir da hora seguinte
      const edge = new Date(row.backfill_cursor ?? row.live_from).getTime();
      coveredFromMs = Math.floor(edge / 3_600_000) * 3_600_000 + 3_600_000;
    }
    this.flowReadyCache.set(siteId, { at: Date.now(), coveredFromMs });
    return coveredFromMs;
  }

  async flowRollupReady(siteId: string): Promise<boolean> {
    return (await this.flowRollupCoveredFrom(siteId)) === -Infinity;
  }

  /**
   * Soma ao resumo, hora a hora (do mais novo ao mais antigo), os logs gravados antes de live_from.
   * Um backend por vez (advisory lock), uma hora por comando e uma pausa entre elas: não disputa o
   * banco com a ingestão nem com as telas. Retoma de onde parou se o processo reiniciar.
   */
  async backfillFlowRollup(): Promise<void> {
    if (!this.isEnabled() || this.flowBackfillRunning) return;
    this.flowBackfillRunning = true;
    const pool = this.getPool();
    let lock: PoolClient;
    try {
      lock = await pool.connect();
    } catch {
      this.flowBackfillRunning = false;
      return;
    }
    let locked = false;
    try {
      const got = await lock.query<{ ok: boolean }>('SELECT pg_try_advisory_lock(727003) AS ok');
      locked = Boolean(got.rows[0]?.ok);
      if (!locked) return;
      await pool.query(
        `INSERT INTO syslog_flow_state (site_id, live_from)
         SELECT id, now() FROM sites ON CONFLICT (site_id) DO NOTHING`
      );
      const pending = await pool.query<{ site_id: string; live_from: Date; backfill_cursor: Date | null }>(
        'SELECT site_id, live_from, backfill_cursor FROM syslog_flow_state WHERE NOT backfill_done'
      );
      for (const row of pending.rows) {
        const siteId = row.site_id;
        const oldestRes = await pool.query<{ t: Date | null }>(
          'SELECT ingested_at AS t FROM syslogs WHERE site_id = $1 ORDER BY ingested_at ASC LIMIT 1',
          [siteId]
        );
        const oldestMs = oldestRes.rows[0]?.t ? new Date(oldestRes.rows[0].t).getTime() : null;
        let upper = new Date(row.backfill_cursor ?? row.live_from).getTime();
        const started = Date.now();
        while (oldestMs !== null && upper > oldestMs) {
          const lower = Math.max(oldestMs, upper - 3_600_000);
          const upperIso = new Date(upper).toISOString();
          await this.withTransaction(async (client) => {
            await client.query('SET LOCAL statement_timeout = 300000');
            await client.query(
              `WITH fl AS (
                 SELECT ${FLOW_SELECT}
                   FROM syslogs
                  WHERE site_id = $1 AND ingested_at >= $2 AND ingested_at < $3
                    AND event_at IS NOT NULL AND ${FLOW_WHERE}
                  GROUP BY 1, 2, 3, 4, 5, 6
               )
               INSERT INTO syslog_flow_hourly (site_id, bucket, src, dst, proto, port, blocked, c, bytes, last_at, zone)
               SELECT $1::text, b, src, dst, proto, port, blk, c, bytes, last_at, zone FROM fl
                ORDER BY b, src, dst, proto, port, blk
               ${FLOW_UPSERT}`,
              [siteId, new Date(lower).toISOString(), upperIso]
            );
            await client.query(
              `WITH rl AS (
                 SELECT ${RADAR_SELECT}
                   FROM syslogs
                  WHERE site_id = $1 AND ingested_at >= $2 AND ingested_at < $3
                    AND event_at IS NOT NULL AND ${FLOW_WHERE}
                  GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
               )
               INSERT INTO syslog_radar_hourly (site_id, bucket, src, zone, usr, dst, host, appcat, proto, port, app, blocked, c, bytes, last_at)
               SELECT $1::text, ${RADAR_COLS}, c, bytes, last_at FROM rl
                ORDER BY ${RADAR_COLS}
               ${RADAR_UPSERT}`,
              [siteId, new Date(lower).toISOString(), upperIso]
            );
            await client.query('UPDATE syslog_flow_state SET backfill_cursor = $2 WHERE site_id = $1', [
              siteId,
              new Date(lower).toISOString(),
            ]);
          });
          upper = lower;
          this.flowReadyCache.delete(siteId);
          // pausa generosa: em disco lento o backfill não pode roubar a vez da ingestão e das telas
          await new Promise((resolve) => setTimeout(resolve, 1500));
        }
        await pool.query('UPDATE syslog_flow_state SET backfill_done = true WHERE site_id = $1', [siteId]);
        this.flowReadyCache.delete(siteId);
        this.flowLive.delete(siteId);
        console.log(
          `[PostgreSQL] Resumo de conexões pronto para ${siteId} (${Math.round((Date.now() - started) / 1000)} s).`
        );
      }
    } catch (err) {
      console.warn('[PostgreSQL] Backfill do resumo de conexões interrompido:', err instanceof Error ? err.message : err);
    } finally {
      if (locked) await lock.query('SELECT pg_advisory_unlock(727003)').catch(() => undefined);
      lock.release();
      this.flowBackfillRunning = false;
    }
  }

  /**
   * Conexões agregadas do resumo por hora (mesmo formato de aggregateBehavior). A primeira hora entra
   * inteira (granularidade de 1 h). null se o resumo ainda não cobre este firewall.
   */
  async aggregateBehaviorRollup(siteId: string, sinceIso: string, groupLimit = 100_000) {
    const coveredFrom = await this.flowRollupCoveredFrom(siteId);
    const sinceHourMs = Math.floor(Date.parse(sinceIso) / 3_600_000) * 3_600_000;
    if (coveredFrom === null || !(sinceHourMs >= coveredFrom)) return null;
    const client = await this.getPool().connect();
    try {
      await client.query('BEGIN READ ONLY');
      await client.query('SET LOCAL statement_timeout = 30000');
      const res = await client.query(
        `SELECT src, dst, proto, port, blocked, sum(c)::bigint AS c, sum(bytes)::bigint AS bytes,
                max(last_at) AS last, max(zone) AS zone
           FROM syslog_flow_hourly
          WHERE site_id = $1 AND bucket >= date_trunc('hour', $2::timestamptz)
          GROUP BY 1, 2, 3, 4, 5 ORDER BY c DESC LIMIT $3`,
        [siteId, sinceIso, groupLimit + 1]
      );
      await client.query('COMMIT');
      return {
        groups: res.rows.slice(0, groupLimit).map((r) => ({
          src: String(r.src),
          dst: String(r.dst),
          proto: String(r.proto || ''),
          port: String(r.port || ''),
          blocked: Boolean(r.blocked),
          c: Number(r.c),
          bytes: Number(r.bytes ?? 0),
          last: r.last ? new Date(r.last).toISOString() : null,
          zone: r.zone ? String(r.zone) : undefined,
        })),
        capped: res.rows.length > groupLimit,
        timedOut: false,
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => undefined);
      if ((err as { code?: string }).code === '57014') return { groups: [], capped: false, timedOut: true };
      throw err;
    } finally {
      client.release();
    }
  }

  /** Radares de Destinos/Origens a partir do resumo por hora (mesmo formato de aggregateRadar). */
  async aggregateRadarRollup(siteId: string, sinceIso: string, options: { srcLike?: string; groupLimit?: number } = {}) {
    const coveredFrom = await this.flowRollupCoveredFrom(siteId);
    const sinceHourMs = Math.floor(Date.parse(sinceIso) / 3_600_000) * 3_600_000;
    if (coveredFrom === null || !(sinceHourMs >= coveredFrom)) return null;
    const limit = options.groupLimit ?? 150_000;
    const params: unknown[] = [siteId, sinceIso];
    let srcFilter = '';
    if (options.srcLike) {
      params.push(`%${options.srcLike.toLowerCase().replace(/[\\%_]/g, (c) => `\\${c}`)}%`);
      srcFilter = `AND LOWER(src) LIKE $${params.length}`;
    }
    params.push(limit + 1);
    const client = await this.getPool().connect();
    try {
      await client.query('BEGIN READ ONLY');
      await client.query('SET LOCAL statement_timeout = 30000');
      const res = await client.query(
        `SELECT src, zone, usr, dst, host, appcat, proto, port, app, blocked,
                sum(c)::bigint AS c, sum(bytes)::bigint AS bytes, max(last_at) AS last
           FROM syslog_radar_hourly
          WHERE site_id = $1 AND bucket >= date_trunc('hour', $2::timestamptz) ${srcFilter}
          GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 ORDER BY c DESC LIMIT $${params.length}`,
        params
      );
      await client.query('COMMIT');
      return {
        rows: res.rows.slice(0, limit).map((r) => ({
          src: String(r.src),
          srcZone: String(r.zone),
          user: String(r.usr),
          dst: String(r.dst),
          host: String(r.host ?? ''),
          appCategory: String(r.appcat ?? ''),
          proto: String(r.proto),
          port: String(r.port),
          app: String(r.app),
          blocked: Boolean(r.blocked),
          c: Number(r.c),
          bytes: Number(r.bytes ?? 0),
          last: r.last ? new Date(r.last).toISOString() : null,
        })),
        capped: res.rows.length > limit,
        timedOut: false,
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => undefined);
      if ((err as { code?: string }).code === '57014') return { rows: [], capped: false, timedOut: true };
      throw err;
    } finally {
      client.release();
    }
  }

  /**
   * Atividade por hora do dia a partir de syslog_hourly (contadores já mantidos na ingestão).
   * null se os contadores não estão prontos ou o período passa da janela que eles guardam (~4 dias)
   * e ainda há logs mais antigos que isso.
   */
  async hourOfDayFromCounters(siteId: string, sinceIso: string, tzOffsetMin: number) {
    const pool = this.getPool();
    const ready = await pool.query('SELECT 1 FROM syslog_stats_state WHERE site_id = $1', [siteId]);
    if (ready.rows.length === 0) return null;
    const limitMs = Date.now() - 96 * 3_600_000;
    if (Date.parse(sinceIso) < limitMs) {
      const oldest = await pool.query<{ t: Date | null }>(
        'SELECT ingested_at AS t FROM syslogs WHERE site_id = $1 ORDER BY ingested_at ASC LIMIT 1',
        [siteId]
      );
      const t = oldest.rows[0]?.t ? new Date(oldest.rows[0].t).getTime() : null;
      if (t !== null && t < limitMs) return null;
    }
    const res = await pool.query<{ h: number; total: string; blocked: string }>(
      `SELECT extract(hour FROM (bucket AT TIME ZONE 'UTC') - make_interval(mins => $3::int))::int AS h,
              sum(GREATEST(total, 0))::text AS total, sum(GREATEST(blocked, 0))::text AS blocked
         FROM syslog_hourly WHERE site_id = $1 AND bucket >= date_trunc('hour', $2::timestamptz)
        GROUP BY 1`,
      [siteId, sinceIso, Math.round(tzOffsetMin)]
    );
    return res.rows.map((r) => ({ hour: Number(r.h), total: Number(r.total), blocked: Number(r.blocked) }));
  }

  /** Conexões agregadas para os radares de Destinos e Origens. */
  async aggregateRadar(
    siteId: string,
    sinceIso: string,
    options: { srcLike?: string; groupLimit?: number } = {}
  ) {
    return aggregateRadarDb(this.getPool(), siteId, sinceIso, options);
  }

  /** Análise de aplicação dos logs do ALB (metadados HTTP), agregada no banco. */
  async aggregateHttpInsights(
    siteId: string,
    sinceIso: string,
    groupLimit = 100_000,
    bucketSec = 3600,
    untilIso?: string
  ) {
    return aggregateHttpInsightsDb(this.getPool(), siteId, sinceIso, groupLimit, bucketSec, untilIso);
  }

  /** "Top N" por campo para os painéis de VPC Flow Logs e WAF. */
  async aggregateFacets(
    siteId: string,
    sinceIso: string,
    category: string,
    specs: Array<{
      id: string;
      field: FacetField;
      where?: 'blocked' | 'allowed';
      metric?: 'count' | 'bytes';
    }>,
    bucketSec = 3600,
    extraWhere = '',
    untilIso?: string
  ) {
    return aggregateFacetsDb(this.getPool(), siteId, sinceIso, category, specs, bucketSec, extraWhere, untilIso);
  }

  /** Resumo por recurso (ALB, VPC Flow Logs, WAF) para os cartões da Visão Geral. */
  async aggregateCategorySummary(siteId: string, sinceIso: string, bucketSec = 3600, untilIso?: string) {
    return aggregateCategorySummaryDb(this.getPool(), siteId, sinceIso, bucketSec, untilIso);
  }

  /** Horário do evento mais antigo gravado de uma categoria (null se não há nenhum). */
  async oldestEventAt(siteId: string, category: string): Promise<string | null> {
    const r = await this.getPool().query<{ t: Date | null }>(
      `SELECT min(event_at) AS t FROM syslogs WHERE site_id = $1 AND payload_json->>'categoryName' = $2 AND action <> 'system'`,
      [siteId, category]
    );
    return r.rows[0]?.t ? new Date(r.rows[0].t).toISOString() : null;
  }

  /** Ranking das portas de destino mais acessadas, agregado no banco. */
  async aggregatePorts(siteId: string, sinceIso: string, limit = 25) {
    return aggregatePortsDb(this.getPool(), siteId, sinceIso, limit);
  }

  /**
   * Estatísticas lidas dos contadores (sem varrer a tabela). Devolve null enquanto os contadores
   * deste firewall ainda não foram calculados; o motor então usa a janela em memória e dispara
   * backfillSyslogStats em segundo plano.
   */
  async loadSyslogStats(siteId: string): Promise<SyslogStats | null> {
    const pool = this.getPool();
    const ready = await pool.query('SELECT 1 FROM syslog_stats_state WHERE site_id = $1', [siteId]);
    if (ready.rows.length === 0) return null;

    const [counters, hourlyRes, oldestRes, newestRes] = await Promise.all([
      pool.query<{ action: string; severity: string; total: string }>(
        'SELECT action, severity, total::text AS total FROM syslog_counters WHERE site_id = $1',
        [siteId]
      ),
      pool.query<{ bucket: Date; total: string; allow: string; blocked: string }>(
        `SELECT bucket, total::text AS total, allow::text AS allow, blocked::text AS blocked
         FROM syslog_hourly WHERE site_id = $1 AND bucket >= now() - interval '49 hours'`,
        [siteId]
      ),
      // MIN/MAX por índice (site_id, ingested_at): duas leituras de uma folha cada
      pool.query<{ t: Date | null }>(
        'SELECT ingested_at AS t FROM syslogs WHERE site_id = $1 ORDER BY ingested_at ASC LIMIT 1',
        [siteId]
      ),
      pool.query<{ t: Date | null }>(
        'SELECT ingested_at AS t FROM syslogs WHERE site_id = $1 ORDER BY ingested_at DESC LIMIT 1',
        [siteId]
      ),
    ]);

    const stats: SyslogStats = {
      total: 0,
      oldestAt: oldestRes.rows[0]?.t ? new Date(oldestRes.rows[0].t).toISOString() : null,
      newestAt: newestRes.rows[0]?.t ? new Date(newestRes.rows[0].t).toISOString() : null,
      byAction: {},
      bySeverity: {},
      hourly: hourlyRes.rows.map((r) => ({
        startMs: new Date(r.bucket).getTime(),
        total: Math.max(0, Number(r.total)),
        allow: Math.max(0, Number(r.allow)),
        blocked: Math.max(0, Number(r.blocked)),
      })),
    };
    for (const row of counters.rows) {
      const n = Math.max(0, Number(row.total));
      stats.total += n;
      stats.byAction[row.action] = (stats.byAction[row.action] || 0) + n;
      stats.bySeverity[row.severity] = (stats.bySeverity[row.severity] || 0) + n;
    }
    return stats;
  }

  /**
   * Calcula uma vez os contadores de um firewall a partir da tabela (a única varredura completa).
   * Roda sob um advisory lock: só uma varredura pesada por vez no banco, mesmo com os dois backends.
   * É segura com a ingestão em andamento: compara, num snapshot único, a contagem real com os
   * contadores atuais e aplica só a diferença.
   */
  async backfillSyslogStats(siteId: string): Promise<void> {
    if (!this.isEnabled()) return;
    const pool = this.getPool();
    const lockClient = await pool.connect();
    try {
      await lockClient.query('SELECT pg_advisory_lock(727002)');

      type Delta = { action: string; severity: string; n: number };
      const deltas = new Map<string, Delta>();
      const hourly = new Map<number, { total: number; allow: number; blocked: number }>();

      const snap = await pool.connect();
      try {
        await snap.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
        const real = await snap.query<{ action: string; severity: string; n: string }>(
          'SELECT action, severity, COUNT(*)::text AS n FROM syslogs WHERE site_id = $1 GROUP BY 1, 2',
          [siteId]
        );
        const cur = await snap.query<{ action: string; severity: string; total: string }>(
          'SELECT action, severity, total::text AS total FROM syslog_counters WHERE site_id = $1',
          [siteId]
        );
        const cutoffRes = await snap.query<{ t: Date }>(
          `SELECT date_trunc('hour', now() - interval '73 hours') AS t`
        );
        const cutoff = cutoffRes.rows[0].t;
        const realH = await snap.query<{ b: Date; total: string; allow: string; blocked: string }>(
          `SELECT date_trunc('hour', event_at) AS b, COUNT(*)::text AS total,
                  (COUNT(*) FILTER (WHERE action = 'allow'))::text AS allow,
                  (COUNT(*) FILTER (WHERE action IN ('drop', 'deny', 'reset')))::text AS blocked
           FROM syslogs WHERE site_id = $1 AND event_at >= $2 GROUP BY 1`,
          [siteId, cutoff]
        );
        const curH = await snap.query<{ bucket: Date; total: string; allow: string; blocked: string }>(
          `SELECT bucket, total::text AS total, allow::text AS allow, blocked::text AS blocked
           FROM syslog_hourly WHERE site_id = $1 AND bucket >= $2`,
          [siteId, cutoff]
        );
        await snap.query('COMMIT');

        for (const r of real.rows) {
          deltas.set(`${r.action}\u0000${r.severity}`, { action: r.action, severity: r.severity, n: Number(r.n) });
        }
        for (const r of cur.rows) {
          const key = `${r.action}\u0000${r.severity}`;
          const d = deltas.get(key) ?? { action: r.action, severity: r.severity, n: 0 };
          d.n -= Number(r.total);
          deltas.set(key, d);
        }
        for (const r of realH.rows) {
          hourly.set(new Date(r.b).getTime(), {
            total: Number(r.total),
            allow: Number(r.allow),
            blocked: Number(r.blocked),
          });
        }
        for (const r of curH.rows) {
          const ms = new Date(r.bucket).getTime();
          const d = hourly.get(ms) ?? { total: 0, allow: 0, blocked: 0 };
          d.total -= Number(r.total);
          d.allow -= Number(r.allow);
          d.blocked -= Number(r.blocked);
          hourly.set(ms, d);
        }
      } catch (err) {
        await snap.query('ROLLBACK').catch(() => undefined);
        throw err;
      } finally {
        snap.release();
      }

      const counterRows = [...deltas.values()].filter((d) => d.n !== 0);
      const hourRows = [...hourly.entries()].filter(([, d]) => d.total !== 0 || d.allow !== 0 || d.blocked !== 0);

      // Aplica a diferença tabela por tabela, em transações separadas: nenhuma segura travas das duas
      // ao mesmo tempo, então não forma ciclo com a ingestão/limpeza. É idempotente: se algo falhar
      // no meio, rodar de novo recalcula a diferença contra os contadores atuais.
      if (counterRows.length > 0) {
        await this.withTransaction(async (client) => {
          await client.query(
            `INSERT INTO syslog_counters (site_id, action, severity, total)
             SELECT $1::text, a, s, n FROM unnest($2::text[], $3::text[], $4::bigint[]) AS t(a, s, n)
             ORDER BY a, s
             ON CONFLICT (site_id, action, severity) DO UPDATE SET total = syslog_counters.total + EXCLUDED.total`,
            [siteId, counterRows.map((d) => d.action), counterRows.map((d) => d.severity), counterRows.map((d) => d.n)]
          );
        });
      }
      if (hourRows.length > 0) {
        await this.withTransaction(async (client) => {
          await this.applyHourly(
            client,
            siteId,
            hourRows.map(([ms, d]) => ({ b: new Date(ms).toISOString(), ...d })),
            1
          );
        });
      }
      await pool.query(
        `INSERT INTO syslog_stats_state (site_id, ready_at) VALUES ($1, now())
         ON CONFLICT (site_id) DO UPDATE SET ready_at = now()`,
        [siteId]
      );
    } finally {
      await lockClient.query('SELECT pg_advisory_unlock(727002)').catch(() => undefined);
      lockClient.release();
    }
  }

  async insertMetric(siteId: string, sample: MetricSample): Promise<void> {
    if (!this.isEnabled()) return;
    await this.getPool().query(
      `INSERT INTO metrics (site_id, ts, payload_json) VALUES ($1, $2, $3::jsonb)
       ON CONFLICT (site_id, ts) DO NOTHING`,
      [siteId, sample.ts, JSON.stringify(sample)]
    );
  }

  /**
   * Histórico já agrupado em intervalos (média e pico). Agrupar no banco mantém o gráfico leve e evita
   * cortar justamente os pontos mais novos num período longo.
   */
  async loadMetricSeries(
    siteId: string,
    sinceIso: string,
    bucketSec: number,
    iface: string | null
  ): Promise<MetricPoint[]> {
    const res = await this.getPool().query<Omit<MetricPoint, 'ts'> & { ts: Date }>(
      `WITH s AS (
         SELECT to_timestamp(floor(extract(epoch FROM ts) / $3::int) * $3::int) AS t,
                (payload_json->>'cpuPercent')::float8 AS cpu,
                (payload_json->>'memoryPercent')::float8 AS mem,
                (payload_json->>'activeConnections')::float8 AS conn,
                CASE WHEN $4::text IS NOT NULL THEN
                       CASE WHEN payload_json ? 'ifaces' THEN COALESCE((payload_json->'ifaces'->$4::text->>0)::float8, 0) END
                     WHEN NOT payload_json ? 'ifaces' AND (payload_json->>'wanRxMbps')::float8 = 0
                          AND (payload_json->>'wanTxMbps')::float8 = 0 THEN NULL
                     ELSE (payload_json->>'wanRxMbps')::float8 END AS rx,
                CASE WHEN $4::text IS NOT NULL THEN
                       CASE WHEN payload_json ? 'ifaces' THEN COALESCE((payload_json->'ifaces'->$4::text->>1)::float8, 0) END
                     WHEN NOT payload_json ? 'ifaces' AND (payload_json->>'wanRxMbps')::float8 = 0
                          AND (payload_json->>'wanTxMbps')::float8 = 0 THEN NULL
                     ELSE (payload_json->>'wanTxMbps')::float8 END AS tx
           FROM metrics WHERE site_id = $1 AND ts >= $2
       )
       SELECT t AS ts, avg(cpu) AS "cpuPercent", avg(mem) AS "memoryPercent", avg(conn) AS "activeConnections",
              avg(rx) AS "rxMbps", avg(tx) AS "txMbps", max(rx) AS "rxPeakMbps", max(tx) AS "txPeakMbps",
              max(cpu) AS "cpuPeakPercent", max(mem) AS "memoryPeakPercent", max(conn) AS "connectionsPeak"
         FROM s GROUP BY t ORDER BY t`,
      [siteId, sinceIso, bucketSec, iface]
    );
    return res.rows.map((r) => ({ ...r, ts: r.ts.toISOString() }));
  }

  /** Banda de todas as interfaces, agrupada em intervalos. `times` = intervalos em que houve leitura. */
  async loadInterfaceBuckets(
    siteId: string,
    sinceIso: string,
    bucketSec: number
  ): Promise<{ rows: InterfaceBucket[]; times: number[] }> {
    const res = await this.getPool().query<InterfaceBucket & { name: string | null }>(
      `WITH s AS (
         SELECT (floor(extract(epoch FROM ts) / $3::int) * $3::int * 1000)::float8 AS t, payload_json->'ifaces' AS f
           FROM metrics WHERE site_id = $1 AND ts >= $2 AND payload_json ? 'ifaces'
       ), n AS (SELECT t, count(*) AS n FROM s GROUP BY t),
       i AS (
         SELECT s.t, e.key AS name, sum((e.value->>0)::float8) AS rx, sum((e.value->>1)::float8) AS tx,
                max((e.value->>0)::float8) AS rxp, max((e.value->>1)::float8) AS txp
           FROM s, jsonb_each(s.f) e GROUP BY 1, 2
       )
       SELECT n.t, i.name, i.rx / n.n AS rx, i.tx / n.n AS tx, i.rxp AS "rxPeak", i.txp AS "txPeak"
         FROM n LEFT JOIN i ON i.t = n.t ORDER BY n.t, i.name COLLATE "C"`,
      [siteId, sinceIso, bucketSec]
    );
    return { rows: res.rows.filter((r) => r.name !== null), times: [...new Set(res.rows.map((r) => r.t))] };
  }

  async deleteMetrics(siteId: string): Promise<void> {
    if (!this.isEnabled()) return;
    await this.getPool().query('DELETE FROM metrics WHERE site_id = $1', [siteId]);
  }

  async purgeMetrics(olderThanIso: string): Promise<void> {
    if (!this.isEnabled()) return;
    await this.getPool().query('DELETE FROM metrics WHERE ts < $1', [olderThanIso]);
  }

  async insertConfigSnapshot(
    siteId: string,
    snap: Omit<ConfigSnapshotInfo, 'id'>,
    blobs: Map<string, Buffer>
  ): Promise<number> {
    return this.withTransaction(async (client) => {
      for (const [hash, content] of blobs) {
        await client.query(
          'INSERT INTO config_blobs (site_id, hash, content) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING',
          [siteId, hash, content]
        );
      }
      const res = await client.query<{ id: string }>(
        `INSERT INTO config_snapshots (site_id, day, taken_at, origin, sections_json, changes_json)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb) RETURNING id`,
        [siteId, snap.day, snap.takenAt, snap.trigger, JSON.stringify(snap.sections), snap.changes ? JSON.stringify(snap.changes) : null]
      );
      return Number(res.rows[0].id);
    });
  }

  /** Do mais recente ao mais antigo, sem o conteúdo. */
  async listConfigSnapshots(siteId: string, limit = 500): Promise<ConfigSnapshotInfo[]> {
    const res = await this.getPool().query<{
      id: string;
      day: string;
      taken_at: Date;
      origin: string;
      sections_json: ConfigSnapshotInfo['sections'];
      changes_json: ConfigSnapshotInfo['changes'];
    }>(
      `SELECT id, to_char(day, 'YYYY-MM-DD') AS day, taken_at, origin, sections_json, changes_json
         FROM config_snapshots WHERE site_id = $1 ORDER BY taken_at DESC LIMIT $2`,
      [siteId, limit]
    );
    return res.rows.map((r) => ({
      id: Number(r.id),
      day: r.day,
      takenAt: r.taken_at.toISOString(),
      trigger: r.origin === 'manual' ? 'manual' : 'auto',
      sections: r.sections_json,
      changes: r.changes_json,
    }));
  }

  async loadConfigBlobs(siteId: string, hashes: string[]): Promise<Map<string, Buffer>> {
    if (hashes.length === 0) return new Map();
    const res = await this.getPool().query<{ hash: string; content: Buffer }>(
      'SELECT hash, content FROM config_blobs WHERE site_id = $1 AND hash = ANY($2)',
      [siteId, hashes]
    );
    return new Map(res.rows.map((r) => [r.hash, r.content]));
  }

  /** Guarda 90 dias completos e, dali até um ano, o primeiro snapshot de cada mês. */
  async purgeConfigSnapshots(siteId: string): Promise<void> {
    await this.withTransaction(async (client) => {
      const res = await client.query(
        `DELETE FROM config_snapshots s
          WHERE s.site_id = $1 AND s.taken_at < now() - interval '90 days'
            AND (s.taken_at < now() - interval '365 days'
                 OR s.id <> (SELECT m.id FROM config_snapshots m
                              WHERE m.site_id = s.site_id AND date_trunc('month', m.day) = date_trunc('month', s.day)
                              ORDER BY m.taken_at LIMIT 1))`,
        [siteId]
      );
      if (!res.rowCount) return;
      await client.query(
        `DELETE FROM config_blobs b
          WHERE b.site_id = $1
            AND NOT EXISTS (SELECT 1 FROM config_snapshots s, jsonb_array_elements(s.sections_json) e
                             WHERE s.site_id = b.site_id AND e->>'hash' = b.hash)`,
        [siteId]
      );
    });
  }

  async getDatabaseSizeBytes(): Promise<number> {
    if (!this.isEnabled()) return 0;
    try {
      const res = await this.getPool().query<{ size_bytes: string }>(
        'SELECT pg_database_size(current_database())::text AS size_bytes'
      );
      return Number(res.rows[0]?.size_bytes || '0');
    } catch {
      return 0;
    }
  }

  async maybeReadLegacyJsonFile<T>(filePath: string): Promise<T | null> {
    try {
      const raw = await fs.readFile(path.resolve(filePath), 'utf8');
      return JSON.parse(raw) as T;
    } catch {
      return null;
    }
  }

  async close(): Promise<void> {
    if (this.pool) {
      await this.pool.end();
      this.pool = null;
      this.enabled = false;
    }
  }
}
