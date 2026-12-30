import { hasPortFilter, parsePortFilter, portMatches } from '../shared/ports.ts';
import { createIntel } from './intel.ts';
import { httpFilterMatches, parseHttpFilter } from './httpFilter.ts';
import { EMPTY_BRANDING } from '../shared/branding.ts';
import { sanitizeStoredBranding } from './reportBranding.ts';
import { assertSafeApplianceTarget, assertSafeOutboundUrl, UnsafeOutboundUrlError } from './securityGuards.ts';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import express, { type Router } from 'express';
import { DEFAULT_AI_SETTINGS } from './aiClient.ts';
import {
  DEFAULT_ALERT_SETTINGS,
  evaluateOverviewAlerts,
  normalizeAlertSettings,
} from './alertsEngine.ts';
import { appLog } from './appLogger.ts';
import type { AuthManager } from './authManager.ts';
import type { PostgresStore, SyslogStats } from './database.ts';
import { buildSyslogSearchText, decodeSyslogCursor, SyslogSearchTimeoutError } from './database.ts';
import {
  addEventsToRuntime,
  buildHourlyLogVolume,
  computeIpConsumption,
  computeWindowRankings,
  deriveInterfaceThroughput,
  diffPolicies,
  emptyRuntime,
  envInt,
  HOUR_MS,
  isBlockedAction,
  resolveEventTimeMs,
  toPublicConnection as buildPublicConnection,
  toSyncStatus,
  type SiteRuntime,
} from './engineHelpers.ts';
import { fetchFortiOsAudit, fetchFortiOsConfig, fetchFortiOsLive } from './fortigateClient.ts';
import { generateFortiOsCli, parseFortiGateSyslog } from './fortigateParsers.ts';
import { createFortiGateSampleDataset } from './fortigateSampleData.ts';
import {
  DEFAULT_NOTIFICATION_SETTINGS,
  normalizeNotificationSettings,
  sendNotification,
  severityPasses,
  toPublicNotificationConfig,
} from './notifier.ts';
import {
  accumulateSyslogHits,
  carryOverSyslogHits,
  classifyPolicies,
  generateSonicOsCli,
  parseSonicOsJson,
  parseSonicWallExp,
  parseSonicWallSyslog,
} from './parsers.ts';
import { KIND_CATEGORY } from './facets.ts';
import { createUnrecognizedTracker, type UnrecognizedSource } from './unrecognized.ts';
import { registerPcapRoutes } from './pcap/routes.ts';
import { defaultAwsConfig, detectAwsType, normalizeAwsConfig } from './awsConfig.ts';
import { createAwsIngestor } from './awsIngest.ts';
import { parseAwsObject } from './awsParsers.ts';
import { createAwsSampleDataset } from './awsSampleData.ts';
import { createSampleDataset } from './sampleData.ts';
import { AlertEventBuffer, BOTNET_WINDOW_MS } from './alertBuffer.ts';
import { applyLiveReading, bucketInterfaces, bucketMetrics, summarizeInterfaces, usageBucketSeconds, LiveSiteTelemetry, metricBucketSeconds, sampleFromReading } from './liveTelemetry.ts';
import { readFortiGateSnmp, readSonicWallSnmp, type SnmpParams, type SnmpReading } from './snmpClient.ts';
import { mergeEmailSettings, isEmailConfigured, sendEmail } from './email.ts';
import { createEmailAlerts, type EmailState } from './emailAlerts.ts';
import { createConfigHistory } from './configHistory.ts';
import { formatUptimeSeconds } from './clientUtils.ts';
import { fetchSonicOsAudit, fetchSonicOsConfig, fetchSonicOsInterfaceCounters, wasApiPasswordExpired } from './sonicosClient.ts';
import { SyslogUdpReceiver } from './syslogUdp.ts';
import { buildResourceContext, type ResourceHistory } from './resourceContext.ts';
import { registerAiAndLogsRoutes } from './routes/aiAndLogsRoutes.ts';
import { registerAwsCloudRoutes } from './routes/awsCloudRoutes.ts';
import { registerRadarAndBehaviorRoutes } from './routes/radarAndBehaviorRoutes.ts';
import { registerReportsRoutes } from './routes/reportsRoutes.ts';
import { registerTroubleshootingRoutes } from './routes/troubleshootingRoutes.ts';
import { createAggregateCache } from './routes/routeHelpers.ts';
import type {
  AiProviderSettings,
  AlertRecord,
  ApplianceMetadata,
  AuditOverview,
  ConfigChangeEntry,
  DataStore,
  FirewallConnectionPublic,
  FirewallRule,
  FirewallSiteRecord,
  FirewallSiteSummary,
  FirewallVendor,
  LiveTelemetryStatus,
  MetricSample,
  NatPolicy,
  NotificationSettings,
  OverviewAlert,
  SnmpConfigStored,
  SyslogEvent,
  DeviceHealth,
  TelemetrySnapshot,
  VpnTunnelStatus,
  UdpListenerConfig,
  UdpListenerStatus,
  UdpUnmatchedSource,
} from './types.ts';

const DEFAULT_RETENTION_DAYS = 10;
const DEFAULT_AUTO_SYNC_MINUTES = 5;

/** Limite de eventos aguardando gravação no banco antes de começar a descartar. */
const MAX_PENDING_INSERTS = 200_000;
const MAX_RESOLVED_ALERTS = 300;
const MAX_CONFIG_CHANGES = 50;
/** Aumentar quando a leitura das políticas do SonicWall mudar de forma (ver parseSonicOsJson). */
const POLICY_FORMAT = 2;
const FORTI_POLICY_FORMAT = 1;
/** Sem banco: 7 dias de uma amostra por minuto seria pesado no arquivo; guarda cerca de 1,5 dia. */
const MAX_LOCAL_METRICS = 2016;
/** Folga sobre os 30 dias do maior gráfico, para o mês aparecer sempre inteiro. */
const METRIC_RETENTION_DAYS = 35;

const EMPTY_TELEMETRY: TelemetrySnapshot = {
  interfaces: [],
  vpns: [],
  licenses: [],
};


/** Mesmo critério do banco: IPv4 completo compara exato; texto parcial procura dentro do IP. */
function ipMatches(value: string, filter: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(filter) ? value === filter : value.toLowerCase().includes(filter);
}

export interface VendorEngineOptions {
  vendor: FirewallVendor;
  dataDir: string;
  pgStore: PostgresStore;
  authManager: AuthManager;
}

export interface VendorEngineInstance {
  vendor: FirewallVendor;
  router: Router;
  init: () => Promise<void>;
  purgeExpired: () => Promise<void>;
  shutdown: () => Promise<void>;
}

export { resolveEventTimeMs };

export function createVendorEngine(options: VendorEngineOptions): VendorEngineInstance {
  const { vendor, dataDir, pgStore, authManager } = options;
  const usePg = pgStore.isEnabled();

  // Janela recente mantida em memória para alertas, rankings e IA. Com PostgreSQL o
  // histórico completo fica no banco, limitado apenas pela retenção em dias.
  const MEMORY_WINDOW = envInt('SYSLOG_MEMORY_WINDOW', usePg ? 50_000 : 20_000, 1000);
  // Teto opcional de linhas por firewall (0 = sem teto) para proteger o disco.
  const MAX_ROWS_PER_SITE = envInt('SYSLOG_MAX_ROWS_PER_SITE', 0, 0);

  const isAws = vendor === 'aws';
  const defaultSiteId = isAws ? 'aws-site-default' : vendor === 'fortigate' ? 'fgt-site-default' : 'site-default';
  const defaultSiteName = isAws
    ? 'Conta AWS Principal'
    : vendor === 'fortigate'
      ? 'FortiGate Principal'
      : 'Localidade Principal';
  const defaultPort = vendor === 'fortigate' ? 5515 : 5514;
  const vendorLabel = isAws ? 'AWS' : vendor === 'fortigate' ? 'FortiGate' : 'SonicWall';
  const storeFile = path.join(
    dataDir,
    isAws ? 'store.aws.json' : vendor === 'fortigate' ? 'store.fortigate.json' : 'store.sonicwall.json'
  );
  const legacyStoreFile = path.join(dataDir, 'store.json');

  function defaultUdpConfig(): UdpListenerConfig {
    return {
      enabled: !isAws && process.env.SYSLOG_UDP_AUTOSTART !== 'false',
      port: defaultPort,
      bindAddress: '0.0.0.0',
    };
  }

  function createEmptySite(
    id: string,
    name = defaultSiteName,
    location = 'Matriz'
  ): FirewallSiteRecord {
    const now = new Date().toISOString();
    return {
      id,
      vendor,
      name,
      location,
      notes: '',
      connection: {
        host: '',
        port: 443,
        protocol: 'https',
        username: vendor === 'fortigate' ? 'api-readonly' : 'admin',
        authMode: vendor === 'fortigate' ? 'token' : 'basic',
        vdom: vendor === 'fortigate' ? 'root' : undefined,
        ignoreTlsErrors: false,
        aws: isAws ? defaultAwsConfig() : undefined,
      },
      appliance: {
        model: 'Nenhum appliance sincronizado',
        serialNumber: '-',
        firmware: '-',
        host: '-',
        lastSyncAt: null,
        dataSource: 'none',
      },
      retentionDays: DEFAULT_RETENTION_DAYS,
      lastPurgeAt: null,
      lastPurgedCount: 0,
      syslogs: [],
      rules: [],
      nats: [],
      telemetry: { ...EMPTY_TELEMETRY },
      alertSettings: { ...DEFAULT_ALERT_SETTINGS },
      alertRecords: [],
      autoSyncMinutes: DEFAULT_AUTO_SYNC_MINUTES,
      lastSyncAttemptAt: null,
      lastSyncError: null,
      consecutiveSyncFailures: 0,
      configChanges: [],
      hitsObservedSince: null,
      branding: { ...EMPTY_BRANDING },
      metrics: [],
      createdAt: now,
      updatedAt: now,
    };
  }

  let store: DataStore = {
    vendor,
    activeSiteId: defaultSiteId,
    sites: {
      [defaultSiteId]: createEmptySite(defaultSiteId),
    },
    aiSettings: { ...DEFAULT_AI_SETTINGS },
    notificationSettings: { ...DEFAULT_NOTIFICATION_SETTINGS },
    udpListener: defaultUdpConfig(),
  };

  let cachedStoreSizeBytes = 0;

  // ---------------------------------------------------------------------------
  // Seleção de site
  // ---------------------------------------------------------------------------

  function getActiveSite(): FirewallSiteRecord {
    const active = store.sites[store.activeSiteId];
    if (active) return active;
    const firstKey = Object.keys(store.sites)[0];
    if (firstKey) {
      store.activeSiteId = firstKey;
      return store.sites[firstKey];
    }
    const fallback = createEmptySite(defaultSiteId);
    store.sites[defaultSiteId] = fallback;
    store.activeSiteId = defaultSiteId;
    return fallback;
  }

  /**
   * Site da requisição: cada aba/usuário informa o seu (?site= ou X-Site-Id), de modo que a
   * seleção de um não interfere na do outro. Sem o parâmetro, usa o padrão do servidor.
   */
  function siteFor(req: express.Request): FirewallSiteRecord {
    const fromQuery = typeof req.query.site === 'string' ? req.query.site : '';
    const fromHeader = typeof req.headers['x-site-id'] === 'string' ? req.headers['x-site-id'] : '';
    const id = fromQuery || fromHeader;
    if (id && store.sites[id]) return store.sites[id];
    return getActiveSite();
  }

  // ---------------------------------------------------------------------------
  // Contadores em tempo de execução
  // ---------------------------------------------------------------------------

  const runtimes = new Map<string, SiteRuntime>();

  function getRuntime(site: FirewallSiteRecord): SiteRuntime {
    let rt = runtimes.get(site.id);
    if (!rt) {
      rt = emptyRuntime();
      addEventsToRuntime(rt, site.syslogs);
      runtimes.set(site.id, rt);
    }
    return rt;
  }

  const alertBuffers = new Map<string, AlertEventBuffer>();
  /** Firewalls cuja janela de alertas ainda está sendo lida do banco: avaliar antes fecharia alertas à toa. */
  const alertSeeding = new Set<string>();

  function getAlertBuffer(site: FirewallSiteRecord): AlertEventBuffer {
    let buffer = alertBuffers.get(site.id);
    if (!buffer) {
      buffer = new AlertEventBuffer();
      buffer.add(site.syslogs.slice().reverse());
      alertBuffers.set(site.id, buffer);
    }
    return buffer;
  }

  async function seedAlertBuffer(site: FirewallSiteRecord): Promise<void> {
    const windowMs = normalizeAlertSettings(site.alertSettings).alertWindowMinutes * 60_000;
    const buffer = getAlertBuffer(site);
    try {
      const stored = await pgStore.loadAlertEvents(
        site.id,
        new Date(Date.now() - windowMs).toISOString(),
        new Date(Date.now() - BOTNET_WINDOW_MS).toISOString()
      );
      // Se os logs foram apagados durante a leitura, o buffer já é outro
      if (alertBuffers.get(site.id) === buffer) buffer.seed(stored);
    } catch (err) {
      appLog.warn(
        vendor,
        'boot',
        `Alertas de ${site.name}: histórico recente não pôde ser lido; a janela se completa com os próximos logs`,
        err instanceof Error ? err.message : String(err)
      );
    } finally {
      alertSeeding.delete(site.id);
    }
  }

  function applyDbStats(rt: SiteRuntime, stats: SyslogStats): void {
    rt.total = stats.total;
    rt.oldestAt = stats.oldestAt;
    rt.newestAt = stats.newestAt;
    rt.byAction = stats.byAction;
    rt.bySeverity = stats.bySeverity;
    rt.hourly = new Map(
      stats.hourly.map((h) => [h.startMs, { total: h.total, allow: h.allow, blocked: h.blocked }])
    );
    const newestMs = stats.newestAt ? Date.parse(stats.newestAt) : Number.NaN;
    rt.lastEventAtMs = Number.isFinite(newestMs) ? newestMs : null;
  }

  /** Recalcula os contadores a partir da fonte da verdade (banco ou memória). */
  async function rebuildRuntime(site: FirewallSiteRecord): Promise<void> {
    const previous = runtimes.get(site.id);
    const rt = emptyRuntime();
    rt.syncing = previous?.syncing ?? false;
    if (usePg) {
      await flushPendingInserts();
      const stats = await pgStore.loadSyslogStats(site.id);
      if (stats) {
        applyDbStats(rt, stats);
      } else {
        // Contadores ainda não calculados: usa a janela em memória por enquanto e calcula em segundo plano
        addEventsToRuntime(rt, site.syslogs);
        void ensureStatsBackfilled(site);
      }
    } else {
      addEventsToRuntime(rt, site.syslogs);
    }
    runtimes.set(site.id, rt);
  }

  const statsBackfilling = new Set<string>();

  /** Calcula os contadores de syslog de um firewall uma única vez (varredura completa, em segundo plano). */
  async function ensureStatsBackfilled(site: FirewallSiteRecord): Promise<void> {
    if (!usePg || statsBackfilling.has(site.id)) return;
    statsBackfilling.add(site.id);
    const t0 = Date.now();
    try {
      appLog.info(
        vendor,
        'boot',
        `Calculando os contadores de syslog de "${site.name}" (acontece uma única vez; em disco lento pode levar vários minutos)`
      );
      await pgStore.backfillSyslogStats(site.id);
      await rebuildRuntime(site);
      appLog.info(
        vendor,
        'boot',
        `Contadores de syslog de "${site.name}" prontos em ${((Date.now() - t0) / 1000).toFixed(1)}s`
      );
    } catch (err) {
      appLog.error(
        vendor,
        'boot',
        `Falha ao calcular os contadores de syslog de "${site.name}"`,
        err instanceof Error ? err.message : String(err)
      );
    } finally {
      statsBackfilling.delete(site.id);
    }
  }

  // ---------------------------------------------------------------------------
  // Classificação de políticas (preguiçosa: só quando alguém vai ler)
  // ---------------------------------------------------------------------------

  const classifyDirty = new Set<string>();

  function ensureClassified(site: FirewallSiteRecord): void {
    if (!classifyDirty.has(site.id)) return;
    classifyDirty.delete(site.id);
    const classified = classifyPolicies(site.rules, site.nats, {
      observedSince: site.hitsObservedSince,
      uptimeSeconds: site.appliance.uptimeSeconds,
      preferApplianceHits: true,
      ...(vendor === 'fortigate'
        ? { wanInterfaces: site.telemetry.interfaces.filter((i) => i.role !== 'internal').map((i) => i.name) }
        : {}),
    });
    site.rules = classified.rules;
    site.nats = classified.nats;
  }

  function resetSyslogHits(site: FirewallSiteRecord): void {
    for (const r of site.rules) {
      r.syslogHits = 0;
      r.lastHitAt = null;
    }
    for (const n of site.nats) {
      n.syslogHits = 0;
      n.lastHitAt = null;
    }
    site.hitsObservedSince = null;
    classifyDirty.add(site.id);
  }

  // ---------------------------------------------------------------------------
  // Persistência
  // ---------------------------------------------------------------------------

  let saveTimer: NodeJS.Timeout | null = null;
  let saveDueAt = 0;
  let persistChain: Promise<void> = Promise.resolve();
  const pendingPolicySiteIds = new Set<string>();
  const pendingAlertSiteIds = new Set<string>();

  async function persistNow(): Promise<void> {
    if (saveTimer) {
      clearTimeout(saveTimer);
      saveTimer = null;
    }
    const dirtyPolicies = new Set(pendingPolicySiteIds);
    const dirtyAlerts = new Set(pendingAlertSiteIds);
    pendingPolicySiteIds.clear();
    pendingAlertSiteIds.clear();

    persistChain = persistChain.then(async () => {
      try {
        for (const id of dirtyPolicies) {
          const site = store.sites[id];
          if (site) ensureClassified(site);
        }
        if (usePg) {
          await pgStore.saveFullStore(vendor, store, dirtyPolicies, dirtyAlerts);
          cachedStoreSizeBytes = await pgStore.getDatabaseSizeBytes();
          return;
        }
        for (const site of Object.values(store.sites)) ensureClassified(site);
        await fs.mkdir(dataDir, { recursive: true });
        const serialized = JSON.stringify(store);
        const tmpFile = `${storeFile}.tmp`;
        await fs.writeFile(tmpFile, serialized, { encoding: 'utf8', mode: 0o600 });
        await fs.rename(tmpFile, storeFile);
        cachedStoreSizeBytes = Buffer.byteLength(serialized, 'utf8');
      } catch (err) {
        // Recoloca na fila para a próxima tentativa
        for (const id of dirtyPolicies) pendingPolicySiteIds.add(id);
        for (const id of dirtyAlerts) pendingAlertSiteIds.add(id);
        console.error(`[${vendor}] Erro ao persistir estado:`, err);
      }
    });
    await persistChain;
  }

  function schedulePersist(opts?: {
    policySiteId?: string;
    alertSiteId?: string;
    delayMs?: number;
  }): void {
    if (opts?.policySiteId) pendingPolicySiteIds.add(opts.policySiteId);
    if (opts?.alertSiteId) pendingAlertSiteIds.add(opts.alertSiteId);

    const dueAt = Date.now() + (opts?.delayMs ?? 400);
    if (saveTimer && saveDueAt <= dueAt) return;
    if (saveTimer) clearTimeout(saveTimer);
    saveDueAt = dueAt;
    saveTimer = setTimeout(() => {
      saveTimer = null;
      void persistNow();
    }, Math.max(0, dueAt - Date.now()));
  }

  // Fila de gravação incremental de syslogs no PostgreSQL
  const pendingInserts = new Map<string, SyslogEvent[]>();
  let pendingInsertCount = 0;
  let droppedInsertCount = 0;
  let flushChain: Promise<void> = Promise.resolve();

  function queueInserts(siteId: string, events: SyslogEvent[]): void {
    if (!usePg) return;
    if (pendingInsertCount + events.length > MAX_PENDING_INSERTS) {
      droppedInsertCount += events.length;
      if (droppedInsertCount % 10_000 < events.length) {
        console.error(
          `[${vendor}] Banco não acompanha a ingestão: ${droppedInsertCount} evento(s) descartado(s) da fila de gravação.`
        );
      }
      return;
    }
    let list = pendingInserts.get(siteId);
    if (!list) {
      list = [];
      pendingInserts.set(siteId, list);
    }
    for (const ev of events) list.push(ev);
    pendingInsertCount += events.length;
  }

  /**
   * Para leituras: espera a fila de gravação no máximo 1,5 s. Com o disco ocupado (vacuum, limpeza,
   * backfill) a fila pode levar muito mais, e a tela ficava pendurada esperando gravações que não
   * mudam quase nada no resultado.
   */
  function flushForRead(): Promise<void> {
    return Promise.race([
      flushPendingInserts().catch(() => undefined),
      new Promise<void>((resolve) => setTimeout(resolve, 1500)),
    ]);
  }

  function flushPendingInserts(): Promise<void> {
    if (!usePg) return Promise.resolve();
    flushChain = flushChain.then(async () => {
      if (pendingInsertCount === 0) return;
      // O site precisa existir no banco antes dos eventos (chave estrangeira)
      if (saveTimer) await persistNow();

      const batches = [...pendingInserts.entries()];
      pendingInserts.clear();
      pendingInsertCount = 0;

      for (const [siteId, events] of batches) {
        if (!store.sites[siteId]) continue;
        try {
          await pgStore.insertSyslogs(siteId, vendor, events, resolveEventTimeMs);
        } catch (err) {
          console.error(
            `[${vendor}] Falha ao gravar ${events.length} syslog(s); nova tentativa em instantes:`,
            err instanceof Error ? err.message : err
          );
          if (store.sites[siteId]) queueInserts(siteId, events);
        }
      }
    });
    return flushChain;
  }

  async function refreshStoreSize(): Promise<void> {
    if (usePg) {
      cachedStoreSizeBytes = await pgStore.getDatabaseSizeBytes();
      return;
    }
    try {
      const stat = await fs.stat(storeFile);
      cachedStoreSizeBytes = stat.size;
    } catch {
      cachedStoreSizeBytes = 0;
    }
  }

  // ---------------------------------------------------------------------------
  // Ingestão e retenção de syslogs
  // ---------------------------------------------------------------------------

  /** `newEvents` em ordem cronológica (mais antigo primeiro). */
  function appendSyslogsToSite(site: FirewallSiteRecord, newEvents: SyslogEvent[]): number {
    if (newEvents.length === 0) return 0;
    getAlertBuffer(site).add(newEvents);

    let truncated = false;
    if (newEvents.length >= MEMORY_WINDOW) {
      // Lote maior ou igual à janela inteira: pega apenas os últimos MEMORY_WINDOW sem concatenar o antigo
      const windowSlice = newEvents.slice(newEvents.length - MEMORY_WINDOW);
      windowSlice.reverse();
      site.syslogs = windowSlice;
      truncated = true;
    } else {
      const newestFirst = newEvents.slice().reverse();
      const keepOld = MEMORY_WINDOW - newestFirst.length;
      if (site.syslogs.length > keepOld) {
        site.syslogs = newestFirst.concat(site.syslogs.slice(0, keepOld));
        truncated = true;
      } else {
        site.syslogs = newestFirst.concat(site.syslogs);
      }
    }

    if (!usePg && truncated) {
      // Sem banco, a janela em memória é todo o armazenamento: os totais refletem só ela
      const rt = emptyRuntime();
      rt.syncing = runtimes.get(site.id)?.syncing ?? false;
      addEventsToRuntime(rt, site.syslogs);
      runtimes.set(site.id, rt);
    } else {
      addEventsToRuntime(getRuntime(site), newEvents);
    }

    if (!site.hitsObservedSince) site.hitsObservedSince = new Date().toISOString();
    if (site.rules.length > 0 || site.nats.length > 0) {
      accumulateSyslogHits(site.rules, site.nats, newEvents, vendor === 'fortigate');
      classifyDirty.add(site.id);
    }

    site.updatedAt = new Date().toISOString();
    queueInserts(site.id, newEvents);
    // Contadores de uso mudam a cada lote: grava as políticas de forma espaçada
    schedulePersist({ policySiteId: site.id, delayMs: usePg ? 30_000 : 5_000 });
    return newEvents.length;
  }

  async function clearSyslogs(site: FirewallSiteRecord): Promise<void> {
    site.syslogs = [];
    alertBuffers.delete(site.id);
    udpBuffer.delete(site.id);
    const queued = pendingInserts.get(site.id);
    if (queued) {
      pendingInsertCount -= queued.length;
      pendingInserts.delete(site.id);
    }
    if (usePg) {
      await flushChain.catch(() => undefined);
      await pgStore.deleteSyslogs(site.id);
    }
    const rt = emptyRuntime();
    rt.syncing = runtimes.get(site.id)?.syncing ?? false;
    runtimes.set(site.id, rt);
    resetSyslogHits(site);
    site.updatedAt = new Date().toISOString();
  }

  async function purgeExpiredSyslogsForSite(
    site: FirewallSiteRecord,
    forceTimestampUpdate = false
  ): Promise<number> {
    const days = Math.max(1, site.retentionDays || DEFAULT_RETENTION_DAYS);
    const cutoffMs = Date.now() - days * 24 * HOUR_MS;
    const cutoffIso = new Date(cutoffMs).toISOString();

    const before = site.syslogs.length;
    site.syslogs = site.syslogs.filter((ev) => {
      const ms = Date.parse(ev.ingestedAt || '');
      return !Number.isFinite(ms) || ms >= cutoffMs;
    });
    let purged = before - site.syslogs.length;

    if (usePg) {
      await flushPendingInserts();
      purged = await pgStore.purgeSyslogs(site.id, cutoffIso, MAX_ROWS_PER_SITE);
    }

    if (purged > 0) await rebuildRuntime(site);
    if (purged > 0 || forceTimestampUpdate) {
      site.lastPurgeAt = new Date().toISOString();
      site.lastPurgedCount = purged;
      schedulePersist();
    }
    return purged;
  }

  async function purgeExpiredAcrossAllSites(): Promise<void> {
    for (const site of Object.values(store.sites)) {
      try {
        await purgeExpiredSyslogsForSite(site, false);
      } catch (err) {
        console.error(`[${vendor}] Erro na limpeza de retenção de ${site.name}:`, err);
      }
    }
    if (usePg) {
      await pgStore
        .purgeMetrics(new Date(Date.now() - METRIC_RETENTION_DAYS * 24 * HOUR_MS).toISOString())
        .catch(() => undefined);
      await refreshStoreSize();
    }
  }

  // ---------------------------------------------------------------------------
  // Carga inicial
  // ---------------------------------------------------------------------------

  function normalizeLoadedSite(
    raw: Partial<FirewallSiteRecord>,
    fallbackId: string
  ): FirewallSiteRecord {
    const base = createEmptySite(
      raw.id || fallbackId,
      raw.name || defaultSiteName,
      raw.location || ''
    );
    const normalizedLogs = Array.isArray(raw.syslogs)
      ? raw.syslogs.map((ev) => ({
          ...ev,
          ingestedAt: ev.ingestedAt || new Date().toISOString(),
        }))
      : [];
    const site: FirewallSiteRecord = {
      ...base,
      id: raw.id || fallbackId,
      vendor,
      name: raw.name || base.name,
      location: typeof raw.location === 'string' ? raw.location : '',
      notes: typeof raw.notes === 'string' ? raw.notes : '',
      connection: raw.connection
        ? {
            host: String(raw.connection.host || ''),
            port: Number(raw.connection.port || 443),
            protocol: raw.connection.protocol === 'http' ? 'http' : 'https',
            username: String(raw.connection.username || (vendor === 'fortigate' ? 'api-readonly' : 'admin')),
            passwordEncrypted: raw.connection.passwordEncrypted,
            authMode: raw.connection.authMode || (vendor === 'fortigate' ? 'token' : 'basic'),
            vdom: raw.connection.vdom || (vendor === 'fortigate' ? 'root' : undefined),
            ignoreTlsErrors: raw.connection.ignoreTlsErrors === true,
            aws: isAws ? normalizeAwsConfig(raw.connection.aws) : undefined,
            snmp: raw.connection.snmp,
          }
        : base.connection,
      appliance: raw.appliance || base.appliance,
      retentionDays:
        typeof raw.retentionDays === 'number' && raw.retentionDays >= 1
          ? raw.retentionDays
          : DEFAULT_RETENTION_DAYS,
      lastPurgeAt: raw.lastPurgeAt ?? null,
      lastPurgedCount: typeof raw.lastPurgedCount === 'number' ? raw.lastPurgedCount : 0,
      syslogs: normalizedLogs,
      rules: Array.isArray(raw.rules) ? raw.rules : [],
      nats: Array.isArray(raw.nats) ? raw.nats : [],
      telemetry: raw.telemetry
        ? {
            interfaces: Array.isArray(raw.telemetry.interfaces) ? raw.telemetry.interfaces : [],
            vpns: Array.isArray(raw.telemetry.vpns) ? raw.telemetry.vpns : [],
            licenses: Array.isArray(raw.telemetry.licenses) ? raw.telemetry.licenses : [],
            ...(raw.telemetry.health ? { health: raw.telemetry.health } : {}),
          }
        : { ...EMPTY_TELEMETRY },
      alertSettings: normalizeAlertSettings(raw.alertSettings),
      alertRecords: Array.isArray(raw.alertRecords) ? raw.alertRecords : [],
      autoSyncMinutes:
        typeof raw.autoSyncMinutes === 'number' && raw.autoSyncMinutes >= 0
          ? Math.min(1440, Math.round(raw.autoSyncMinutes))
          : DEFAULT_AUTO_SYNC_MINUTES,
      lastSyncAttemptAt: raw.lastSyncAttemptAt ?? null,
      lastSyncError: raw.lastSyncError ?? null,
      consecutiveSyncFailures:
        typeof raw.consecutiveSyncFailures === 'number' ? raw.consecutiveSyncFailures : 0,
      configChanges: Array.isArray(raw.configChanges) ? raw.configChanges : [],
      hitsObservedSince: raw.hitsObservedSince ?? null,
      branding: sanitizeStoredBranding(raw.branding),
      metrics: Array.isArray(raw.metrics) ? raw.metrics : [],
      createdAt: raw.createdAt || base.createdAt,
      updatedAt: raw.updatedAt || base.updatedAt,
    };
    classifyDirty.add(site.id);
    return site;
  }

  function hydrateParsedStore(parsed: Record<string, unknown>): void {
    const aiSettings: AiProviderSettings =
      parsed.aiSettings && typeof parsed.aiSettings === 'object'
        ? { ...DEFAULT_AI_SETTINGS, ...(parsed.aiSettings as Partial<AiProviderSettings>) }
        : { ...DEFAULT_AI_SETTINGS };
    const notificationSettings = normalizeNotificationSettings(
      parsed.notificationSettings as Partial<NotificationSettings> | undefined
    );
    const rawUdp = parsed.udpListener as Partial<UdpListenerConfig> | undefined;
    const udpListener: UdpListenerConfig =
      rawUdp && typeof rawUdp === 'object'
        ? {
            enabled: rawUdp.enabled !== false,
            port:
              Number.isInteger(rawUdp.port) && Number(rawUdp.port) > 0 && Number(rawUdp.port) < 65536
                ? Number(rawUdp.port)
                : defaultPort,
            bindAddress: typeof rawUdp.bindAddress === 'string' ? rawUdp.bindAddress : '0.0.0.0',
          }
        : defaultUdpConfig();

    if (parsed && parsed.sites && typeof parsed.sites === 'object' && !Array.isArray(parsed.sites)) {
      const sitesMap: Record<string, FirewallSiteRecord> = {};
      for (const [siteId, rawSite] of Object.entries(
        parsed.sites as Record<string, Partial<FirewallSiteRecord>>
      )) {
        if (rawSite && typeof rawSite === 'object') {
          const normalized = normalizeLoadedSite(rawSite, siteId);
          sitesMap[normalized.id] = normalized;
        }
      }
      if (Object.keys(sitesMap).length === 0) {
        sitesMap[defaultSiteId] = createEmptySite(defaultSiteId);
      }
      const activeId =
        typeof parsed.activeSiteId === 'string' && sitesMap[parsed.activeSiteId]
          ? parsed.activeSiteId
          : Object.keys(sitesMap)[0];

      store = { vendor, activeSiteId: activeId, sites: sitesMap, aiSettings, notificationSettings, udpListener };
    } else if (
      vendor === 'sonicwall' &&
      parsed &&
      Array.isArray(parsed.syslogs) &&
      Array.isArray(parsed.rules) &&
      Array.isArray(parsed.nats)
    ) {
      const migrated = normalizeLoadedSite(
        {
          id: defaultSiteId,
          name: defaultSiteName,
          location: 'Matriz',
          appliance: parsed.appliance as ApplianceMetadata | undefined,
          retentionDays: parsed.retentionDays as number | undefined,
          lastPurgeAt: (parsed.lastPurgeAt as string | null) ?? null,
          lastPurgedCount: (parsed.lastPurgedCount as number | undefined) ?? 0,
          syslogs: parsed.syslogs as SyslogEvent[],
          rules: parsed.rules as FirewallRule[],
          nats: parsed.nats as NatPolicy[],
          telemetry: parsed.telemetry as TelemetrySnapshot | undefined,
          alertSettings: parsed.alertSettings as FirewallSiteRecord['alertSettings'] | undefined,
        },
        defaultSiteId
      );
      store = {
        vendor,
        activeSiteId: defaultSiteId,
        sites: { [defaultSiteId]: migrated },
        aiSettings,
        notificationSettings,
        udpListener,
      };
    }
  }

  async function loadStoreFromStorage(): Promise<void> {
    if (usePg) {
      const hasSites = await pgStore.hasAnySites(vendor);
      if (hasSites) {
        const pgLoaded = await pgStore.loadStore(vendor, MEMORY_WINDOW);
        hydrateParsedStore({
          activeSiteId: pgLoaded.activeSiteId ?? undefined,
          aiSettings: pgLoaded.aiSettings ?? undefined,
          notificationSettings: pgLoaded.notificationSettings ?? undefined,
          udpListener: pgLoaded.udpListener ?? undefined,
          sites: pgLoaded.sites,
        });
      } else {
        // Primeira subida com banco vazio: migra o arquivo JSON legado, se existir
        let legacy: Record<string, unknown> | null = null;
        if (vendor === 'sonicwall') {
          legacy =
            (await pgStore.maybeReadLegacyJsonFile<Record<string, unknown>>(storeFile)) ||
            (await pgStore.maybeReadLegacyJsonFile<Record<string, unknown>>(legacyStoreFile));
        } else {
          legacy = await pgStore.maybeReadLegacyJsonFile<Record<string, unknown>>(storeFile);
        }
        if (legacy) hydrateParsedStore(legacy);

        const sharedAi = await pgStore.loadSharedAiSettings();
        if (sharedAi) store.aiSettings = { ...DEFAULT_AI_SETTINGS, ...sharedAi };
        const sharedNotif = await pgStore.loadSharedSetting<Partial<NotificationSettings>>(
          'notification_settings'
        );
        if (sharedNotif) store.notificationSettings = normalizeNotificationSettings(sharedNotif);

        for (const site of Object.values(store.sites)) ensureClassified(site);
        await pgStore.saveFullStore(vendor, store);
        for (const site of Object.values(store.sites)) {
          if (site.syslogs.length > 0) {
            await pgStore.insertSyslogs(site.id, vendor, site.syslogs, resolveEventTimeMs);
            if (site.syslogs.length > MEMORY_WINDOW) site.syslogs.length = MEMORY_WINDOW;
          }
        }
      }
      for (const site of Object.values(store.sites)) {
        const rt = emptyRuntime();
        const stats = await pgStore.loadSyslogStats(site.id);
        if (stats) {
          applyDbStats(rt, stats);
        } else {
          addEventsToRuntime(rt, site.syslogs);
          void ensureStatsBackfilled(site);
        }
        runtimes.set(site.id, rt);
      }
      await refreshStoreSize();
      return;
    }

    try {
      const content = await fs.readFile(storeFile, 'utf8');
      hydrateParsedStore(JSON.parse(content) as Record<string, unknown>);
    } catch {
      if (vendor === 'sonicwall') {
        try {
          const legacyContent = await fs.readFile(legacyStoreFile, 'utf8');
          hydrateParsedStore(JSON.parse(legacyContent) as Record<string, unknown>);
        } catch {
          // Sem arquivo legado
        }
      }
    }
    for (const site of Object.values(store.sites)) {
      if (site.syslogs.length > MEMORY_WINDOW) site.syslogs.length = MEMORY_WINDOW;
    }
    await refreshStoreSize();
  }

  // ---------------------------------------------------------------------------
  // Receptor UDP
  // ---------------------------------------------------------------------------

  const unmatchedSources = new Map<string, UdpUnmatchedSource>();
  let unmatchedEvents = 0;

  function findMatchingSiteForUdpEvent(
    ev: SyslogEvent,
    remoteAddress: string
  ): FirewallSiteRecord | null {
    const sn = (ev.serialNumber || '').trim().toLowerCase();
    const fw = (ev.firewallHost || '').trim().toLowerCase();
    const remote = remoteAddress.trim().toLowerCase();
    const sites = Object.values(store.sites);

    if (sn && sn !== '-') {
      const bySerial = sites.find((s) => s.appliance.serialNumber.trim().toLowerCase() === sn);
      if (bySerial) return bySerial;
    }

    const hostMatches = (s: FirewallSiteRecord, candidate: string) =>
      s.connection.host.trim().toLowerCase() === candidate ||
      s.appliance.host.split(':')[0].trim().toLowerCase() === candidate;

    if (fw && fw !== '-' && fw !== 'sonicwall' && fw !== 'fortigate') {
      const byHost = sites.find((s) => hostMatches(s, fw) || s.name.trim().toLowerCase() === fw);
      if (byHost) return byHost;
    }

    if (remote) {
      const byRemote = sites.find((s) => hostMatches(s, remote));
      if (byRemote) return byRemote;
    }

    // Com um único firewall cadastrado não há ambiguidade
    if (sites.length === 1) return sites[0];
    return null;
  }

  // Eventos UDP são agrupados e aplicados em lotes curtos para suportar taxas altas
  const udpBuffer = new Map<string, SyslogEvent[]>();

  // Linhas de log que nenhum analisador entendeu (aparecem na aba Syslogs)
  const unrecognized = createUnrecognizedTracker();

  const udpReceiver = new SyslogUdpReceiver((events, remoteAddress) => {
    for (const ev of events) {
      const target = findMatchingSiteForUdpEvent(ev, remoteAddress);
      if (!target) {
        // Não mistura logs de um firewall desconhecido nos dados de outro
        unmatchedEvents += 1;
        const key = `${remoteAddress}|${ev.serialNumber}`;
        const entry = unmatchedSources.get(key) || {
          address: remoteAddress,
          serialNumber: ev.serialNumber || '-',
          count: 0,
          lastSeenAt: ev.ingestedAt,
        };
        entry.count += 1;
        entry.lastSeenAt = ev.ingestedAt;
        unmatchedSources.set(key, entry);
        if (unmatchedSources.size > 50) {
          const oldest = [...unmatchedSources.entries()].sort((a, b) =>
            a[1].lastSeenAt.localeCompare(b[1].lastSeenAt)
          )[0];
          if (oldest) unmatchedSources.delete(oldest[0]);
        }
        continue;
      }
      let list = udpBuffer.get(target.id);
      if (!list) {
        list = [];
        udpBuffer.set(target.id, list);
      }
      list.push(ev);
    }
  }, vendor, (line) => unrecognized.record(line, 'udp'));

  function flushUdpBuffer(): void {
    if (udpBuffer.size === 0) return;
    const batches = [...udpBuffer.entries()];
    udpBuffer.clear();
    for (const [siteId, events] of batches) {
      const site = store.sites[siteId];
      if (site) appendSyslogsToSite(site, events);
    }
  }

  function getUdpStatus(): UdpListenerStatus {
    return {
      ...udpReceiver.getStatus(),
      unmatchedEvents,
      unmatchedSources: [...unmatchedSources.values()]
        .sort((a, b) => b.count - a.count)
        .slice(0, 10),
    };
  }

  // ---------------------------------------------------------------------------
  // Alertas persistentes e notificações
  // ---------------------------------------------------------------------------

  function getNotificationSettings(): NotificationSettings {
    return normalizeNotificationSettings(store.notificationSettings);
  }

  function notificationChannels(settings: NotificationSettings) {
    return {
      webhookUrl: authManager.decryptSecret(settings.webhookUrlEncrypted),
      telegramBotToken: authManager.decryptSecret(settings.telegramBotTokenEncrypted),
      telegramChatId: settings.telegramChatId,
    };
  }

  const emailStateKey = `email_alerts:${vendor}`;
  const emailStateFile = path.join(dataDir, `email-alerts-${vendor}.json`);
  const emailAlerts = createEmailAlerts({
    vendor,
    load: async () =>
      usePg
        ? pgStore.loadSharedSetting<EmailState>(emailStateKey)
        : (JSON.parse(await fs.readFile(emailStateFile, 'utf8')) as EmailState),
    save: async (state) => {
      if (usePg) return pgStore.saveSharedSetting(emailStateKey, state);
      await fs.writeFile(`${emailStateFile}.tmp`, JSON.stringify(state), { encoding: 'utf8', mode: 0o600 });
      await fs.rename(`${emailStateFile}.tmp`, emailStateFile);
    },
    send: (settings, msg) => sendEmail(settings, authManager.decryptSecret(settings.passwordEncrypted), msg),
  });

  /** A configuração é compartilhada entre os backends: relê antes de mostrar ou alterar. */
  async function refreshNotificationSettings(): Promise<void> {
    if (!usePg) return;
    const shared = await pgStore.loadSharedSetting<Partial<NotificationSettings>>('notification_settings');
    if (shared) store.notificationSettings = normalizeNotificationSettings(shared);
  }

  async function saveNotificationSettings(next: NotificationSettings): Promise<void> {
    store.notificationSettings = next;
    if (usePg) await pgStore.saveSharedSetting('notification_settings', next);
    else schedulePersist();
  }

  function dispatchNotification(
    site: FirewallSiteRecord,
    kind: 'opened' | 'resolved',
    records: AlertRecord[]
  ): void {
    const settings = getNotificationSettings();
    if (!settings.enabled || records.length === 0) return;
    const channels = notificationChannels(settings);
    if (!channels.webhookUrl && !(channels.telegramBotToken && channels.telegramChatId)) return;

    void sendNotification(channels, { kind, vendor, siteName: site.name, alerts: records })
      .then((errors) => {
        if (errors.length > 0) {
          console.error(`[${vendor}] Falha ao notificar (${site.name}): ${errors.join(' | ')}`);
        }
      })
      .catch((err) => console.error(`[${vendor}] Erro ao notificar:`, err));
  }

  function evaluateSiteAlerts(site: FirewallSiteRecord): void {
    const rt = getRuntime(site);
    const settings = normalizeAlertSettings(site.alertSettings);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();

    const window = getAlertBuffer(site).read(nowMs, settings.alertWindowMinutes);

    const detected = evaluateOverviewAlerts(
      site.telemetry || EMPTY_TELEMETRY,
      site.syslogs,
      settings,
      vendor,
      {
        nowMs,
        appliance: site.appliance,
        hourly: [...rt.hourly.entries()].map(([startMs, b]) => ({
          startMs,
          total: b.total,
          blocked: b.blocked,
        })),
        lastEventAtMs: rt.lastEventAtMs,
        udpRunning: udpReceiver.getStatus().running,
        consecutiveSyncFailures: site.consecutiveSyncFailures,
        lastSyncError: site.lastSyncError,
        configChanges: site.configChanges,
        latestSnapshot: configHistory?.latest(site.id) ?? null,
        focusEvents: window.events,
        focusSinceMs: window.sinceMs,
        botnetContacts: window.contacts,
      }
    );

    const activeById = new Map<string, AlertRecord>();
    for (const rec of site.alertRecords) {
      if (rec.status !== 'resolved') activeById.set(rec.id, rec);
    }

    let changed = false;
    const opened: AlertRecord[] = [];
    const resolved: AlertRecord[] = [];
    const detectedIds = new Set<string>();

    for (const alert of detected) {
      detectedIds.add(alert.id);
      const existing = activeById.get(alert.id);
      if (existing) {
        if (
          existing.metricValue !== alert.metricValue ||
          existing.severity !== alert.severity ||
          existing.description !== alert.description
        ) {
          changed = true;
        }
        Object.assign(existing, alert, { lastDetectedAt: nowIso });
      } else {
        const rec: AlertRecord = {
          ...alert,
          key: `${alert.id}#${nowMs.toString(36)}`,
          status: 'open',
          firstSeenAt: nowIso,
          lastDetectedAt: nowIso,
          resolvedAt: null,
          acknowledgedBy: null,
          acknowledgedAt: null,
          notifiedAt: null,
        };
        site.alertRecords.unshift(rec);
        opened.push(rec);
        changed = true;
      }
    }

    for (const rec of activeById.values()) {
      if (!detectedIds.has(rec.id)) {
        rec.status = 'resolved';
        rec.resolvedAt = nowIso;
        resolved.push(rec);
        changed = true;
      }
    }

    if (changed) {
      // Mantém todos os ativos e um histórico limitado de resolvidos (30 dias)
      const historyCutoff = nowMs - 30 * 24 * HOUR_MS;
      let resolvedKept = 0;
      site.alertRecords = site.alertRecords.filter((rec) => {
        if (rec.status !== 'resolved') return true;
        const resolvedMs = Date.parse(rec.resolvedAt || '');
        if (Number.isFinite(resolvedMs) && resolvedMs < historyCutoff) return false;
        resolvedKept += 1;
        return resolvedKept <= MAX_RESOLVED_ALERTS;
      });

      const notifSettings = getNotificationSettings();
      const toNotify = opened.filter((r) => severityPasses(r.severity, notifSettings.minSeverity));
      if (notifSettings.enabled && toNotify.length > 0) {
        for (const r of toNotify) r.notifiedAt = nowIso;
        dispatchNotification(site, 'opened', toNotify);
      }
      if (notifSettings.enabled && notifSettings.notifyOnResolve) {
        dispatchNotification(
          site,
          'resolved',
          resolved.filter((r) => r.notifiedAt)
        );
      }
      schedulePersist({ alertSiteId: site.id, delayMs: 2000 });
    }
    emailAlerts.observe(site, site.alertRecords.filter((r) => r.status !== 'resolved'), getNotificationSettings().email, nowMs);
  }

  function getActiveAlerts(site: FirewallSiteRecord): OverviewAlert[] {
    return site.alertRecords
      .filter((r) => r.status !== 'resolved')
      .sort((a, b) => {
        if (a.status !== b.status) return a.status === 'open' ? -1 : 1;
        if (a.severity !== b.severity) return a.severity === 'critical' ? -1 : 1;
        return b.firstSeenAt.localeCompare(a.firstSeenAt);
      });
  }

  async function evaluateAllSites(): Promise<void> {
    await refreshNotificationSettings().catch(() => undefined);
    for (const site of Object.values(store.sites)) {
      if (alertSeeding.has(site.id)) continue;
      try {
        evaluateSiteAlerts(site);
      } catch (err) {
        console.error(`[${vendor}] Erro ao avaliar alertas de ${site.name}:`, err);
      }
    }
    // Não segura a avaliação: um servidor de e-mail lento pode levar segundos por mensagem
    void emailAlerts
      .flush(getNotificationSettings().email, Object.keys(store.sites))
      .catch((err) => console.error(`[${vendor}] Erro na fila de e-mails:`, err));
  }

  // ---------------------------------------------------------------------------
  // Visão geral
  // ---------------------------------------------------------------------------

  function toPublicConnection(site: FirewallSiteRecord): FirewallConnectionPublic {
    return buildPublicConnection(site, vendor);
  }

  function toSiteSummary(site: FirewallSiteRecord): FirewallSiteSummary {
    const active = site.alertRecords.filter((r) => r.status !== 'resolved');
    return {
      id: site.id,
      vendor,
      name: site.name,
      location: site.location,
      notes: site.notes,
      appliance: site.appliance,
      connection: toPublicConnection(site),
      totalSyslogs: getRuntime(site).total,
      rulesCount: site.rules.length,
      natsCount: site.nats.length,
      alertsCount: active.length,
      criticalAlertsCount: active.filter((a) => a.severity === 'critical').length,
      sync: toSyncStatus(site),
      createdAt: site.createdAt,
      updatedAt: site.updatedAt,
    };
  }

  function listAllSiteSummaries(): FirewallSiteSummary[] {
    return Object.values(store.sites)
      .map(toSiteSummary)
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }

  // Cache por referência de array: evita varrer 50.000 syslogs e 9 filtros de regras/NATs a cada
  // polling de /overview quando nada mudou (e limita recálculo em rajadas intensas de UDP).
  const overviewRankingsCache = new Map<
    string,
    {
      syslogsRef: SyslogEvent[];
      at: number;
      hadEvents: boolean;
      rankings: ReturnType<typeof computeWindowRankings>;
    }
  >();
  const policySummaryCache = new Map<
    string,
    {
      rulesRef: FirewallRule[];
      natsRef: NatPolicy[];
      rulesSummary: AuditOverview['rulesSummary'];
      natsSummary: AuditOverview['natsSummary'];
    }
  >();

  function getCachedRankings(site: FirewallSiteRecord): ReturnType<typeof computeWindowRankings> {
    const now = Date.now();
    const cached = overviewRankingsCache.get(site.id);
    if (cached) {
      if (cached.syslogsRef === site.syslogs) return cached.rankings;
      if (site.syslogs.length > 0 && cached.hadEvents && now - cached.at < 2000) {
        return cached.rankings;
      }
    }
    const rankings = computeWindowRankings(site.syslogs);
    overviewRankingsCache.set(site.id, {
      syslogsRef: site.syslogs,
      at: now,
      hadEvents: site.syslogs.length > 0,
      rankings,
    });
    return rankings;
  }

  function getCachedPolicySummaries(site: FirewallSiteRecord): {
    rulesSummary: AuditOverview['rulesSummary'];
    natsSummary: AuditOverview['natsSummary'];
  } {
    const cached = policySummaryCache.get(site.id);
    if (cached && cached.rulesRef === site.rules && cached.natsRef === site.nats) {
      return { rulesSummary: cached.rulesSummary, natsSummary: cached.natsSummary };
    }
    const rulesSummary: AuditOverview['rulesSummary'] = {
      total: site.rules.length,
      active: 0,
      unused: 0,
      shadowed: 0,
      disabled: 0,
      overpermissive: 0,
    };
    for (const r of site.rules) {
      if (r.status === 'active') rulesSummary.active += 1;
      else if (r.status === 'unused') rulesSummary.unused += 1;
      else if (r.status === 'shadowed') rulesSummary.shadowed += 1;
      else if (r.status === 'disabled') rulesSummary.disabled += 1;
      else if (r.status === 'overpermissive') rulesSummary.overpermissive += 1;
    }
    const natsSummary: AuditOverview['natsSummary'] = {
      total: site.nats.length,
      active: 0,
      unused: 0,
      disabled: 0,
      orphaned: 0,
    };
    for (const n of site.nats) {
      if (n.status === 'active') natsSummary.active += 1;
      else if (n.status === 'unused') natsSummary.unused += 1;
      else if (n.status === 'disabled') natsSummary.disabled += 1;
      else if (n.status === 'orphaned') natsSummary.orphaned += 1;
    }
    policySummaryCache.set(site.id, {
      rulesRef: site.rules,
      natsRef: site.nats,
      rulesSummary,
      natsSummary,
    });
    return { rulesSummary, natsSummary };
  }

  function buildOverview(site: FirewallSiteRecord): AuditOverview {
    ensureClassified(site);
    const rt = getRuntime(site);

    // Totais valem para todo o histórico armazenado
    const allow = rt.byAction.allow || 0;
    const blocked = (rt.byAction.drop || 0) + (rt.byAction.deny || 0) + (rt.byAction.reset || 0);
    const system = Math.max(0, rt.total - allow - blocked);
    const criticalAndError =
      (rt.bySeverity.emergency || 0) +
      (rt.bySeverity.alert || 0) +
      (rt.bySeverity.critical || 0) +
      (rt.bySeverity.error || 0);
    const warning = rt.bySeverity.warning || 0;
    const infoAndNotice = Math.max(0, rt.total - criticalAndError - warning);

    const hourlyLogVolume = buildHourlyLogVolume(rt.hourly);
    const { topBlockedSources, topTargetedPorts, zoneTraffic } = getCachedRankings(site);
    const { rulesSummary, natsSummary } = getCachedPolicySummaries(site);

    return {
      vendor,
      activeSite: {
        id: site.id,
        vendor,
        name: site.name,
        location: site.location,
        notes: site.notes,
        connection: toPublicConnection(site),
      },
      sites: listAllSiteSummaries(),
      appliance: site.appliance,
      totalSyslogs: rt.total,
      syslogBreakdown: {
        allow,
        blocked,
        system,
        criticalAndError,
        warning,
        infoAndNotice,
      },
      rulesSummary,
      natsSummary,
      topBlockedSources,
      topTargetedPorts,
      zoneTraffic,
      hourlyLogVolume,
      telemetry: site.telemetry || EMPTY_TELEMETRY,
      alertSettings: normalizeAlertSettings(site.alertSettings),
      alerts: getActiveAlerts(site),
      udpStatus: getUdpStatus(),
      retention: {
        retentionDays: site.retentionDays,
        autoPurgeEnabled: true,
        lastPurgeAt: site.lastPurgeAt,
        lastPurgedCount: site.lastPurgedCount,
        oldestEventAt: rt.oldestAt,
        newestEventAt: rt.newestAt,
        storeSizeBytes: cachedStoreSizeBytes,
      },
      analysisWindowSize: site.syslogs.length,
      sync: toSyncStatus(site),
      configChanges: site.configChanges.slice(0, 10),
      hitsObservedSince: site.hitsObservedSince,
    };
  }

  // ---------------------------------------------------------------------------
  // Sincronização com a API do firewall
  // ---------------------------------------------------------------------------

  // --- Leitura contínua: SNMP a cada 15 s; sem SNMP, contadores pela API a cada minuto -------------

  interface LiveState {
    data: LiveSiteTelemetry;
    busy: boolean;
    nextSnmpMs: number;
    nextApiMs: number;
    nextExtrasMs: number;
    snmpError: string | null;
    apiError: string | null;
  }
  const liveStates = new Map<string, LiveState>();

  function liveOf(site: FirewallSiteRecord): LiveState {
    let st = liveStates.get(site.id);
    if (!st) {
      st = { data: new LiveSiteTelemetry(), busy: false, nextSnmpMs: 0, nextApiMs: 0, nextExtrasMs: 0, snmpError: null, apiError: null };
      liveStates.set(site.id, st);
    }
    return st;
  }

  function snmpParamsOf(site: FirewallSiteRecord): SnmpParams | null {
    const c = site.connection.snmp;
    if (!c || !site.connection.host) return null;
    return {
      host: site.connection.host.replace(/^https?:\/\//i, '').replace(/\/+$/, ''),
      port: c.port,
      version: c.version,
      community: authManager.decryptSecret(c.communityEncrypted),
      user: c.user,
      level: c.level,
      authProtocol: c.authProtocol,
      authKey: authManager.decryptSecret(c.authKeyEncrypted),
      privProtocol: c.privProtocol,
      privKey: authManager.decryptSecret(c.privKeyEncrypted),
    };
  }

  /** Leva VPNs, SD-WAN, disco, HA e sensores para os dados do painel; nulo = não lido, mantém. */
  function applyExtras(site: FirewallSiteRecord, vpns: VpnTunnelStatus[] | null, health: Partial<DeviceHealth>): void {
    const none: DeviceHealth = { at: '', diskPercent: null, sessionRate: null, ha: null, sdwan: [], sensors: [] };
    site.telemetry = {
      ...site.telemetry,
      ...(vpns ? { vpns } : {}),
      health: { ...none, ...site.telemetry.health, ...health, at: new Date().toISOString() },
    };
  }

  const fortiParamsOf = (site: FirewallSiteRecord, secret: string) => ({
    host: site.connection.host,
    port: site.connection.port,
    protocol: site.connection.protocol,
    token: secret,
    vdom: site.connection.vdom,
    ignoreTlsErrors: site.connection.ignoreTlsErrors,
  });

  async function readSnmp(site: FirewallSiteRecord, withExtras = true): Promise<SnmpReading> {
    const params = snmpParamsOf(site);
    if (!params) throw new Error('Informe o endereço do firewall antes de configurar o SNMP.');
    await assertSafeApplianceTarget({ host: params.host, port: params.port, protocol: 'http' });
    if (vendor !== 'fortigate') return readSonicWallSnmp(params);
    const { extras, ...reading } = await readFortiGateSnmp(params, withExtras);
    if (extras) {
      const { sensors, sdwan, ...rest } = extras.health;
      // Vazio por SNMP pode ser só tabela não exposta: fica o que a API leu
      applyExtras(site, extras.vpns?.length ? extras.vpns : null, {
        ...rest,
        ...(sensors.length ? { sensors } : {}),
        ...(sdwan.length ? { sdwan } : {}),
      });
      if (extras.uptimeSeconds) {
        site.appliance = {
          ...site.appliance,
          uptimeSeconds: extras.uptimeSeconds,
          uptimeFormatted: formatUptimeSeconds(extras.uptimeSeconds),
        };
      }
    }
    return reading;
  }

  async function pollLive(site: FirewallSiteRecord): Promise<void> {
    const st = liveOf(site);
    if (st.busy) return;
    st.busy = true;
    try {
      const now = Date.now();
      const { connection: conn } = site;
      const useSnmp = conn.snmp?.enabled === true && Boolean(conn.host);
      if (!useSnmp) st.snmpError = null;
      if (useSnmp && now >= st.nextSnmpMs) {
        try {
          const extrasDue = now >= st.nextExtrasMs;
          if (extrasDue) st.nextExtrasMs = now + 59_000;
          const r = await readSnmp(site, extrasDue);
          if (liveStates.get(site.id) !== st) return;
          st.data.push('snmp', r, r.interfaces);
          if (st.snmpError) appLog.info(vendor, 'snmp', `Leitura SNMP de ${site.name} restabelecida`);
          st.snmpError = null;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (st.snmpError !== msg) appLog.warn(vendor, 'snmp', `Leitura SNMP de ${site.name} falhou`, msg);
          st.snmpError = msg;
          st.nextSnmpMs = now + 60_000;
        }
      }
      // A API só entra quando a última sincronização deu certo: com senha errada, insistir a cada
      // minuto poderia bloquear o usuário no firewall.
      const useApi =
        (!useSnmp || st.snmpError !== null) &&
        now >= st.nextApiMs &&
        site.autoSyncMinutes > 0 &&
        site.appliance.dataSource === 'api' &&
        site.lastSyncError === null &&
        Boolean(site.lastSyncAttemptAt && conn.passwordEncrypted) &&
        !getRuntime(site).syncing;
      if (useApi) {
        st.nextApiMs = now + 59_000;
        try {
          await assertSafeApplianceTarget({ host: conn.host, port: conn.port, protocol: conn.protocol });
          const secret = authManager.decryptSecret(conn.passwordEncrypted);
          if (vendor === 'fortigate') {
            const r = await fetchFortiOsLive(fortiParamsOf(site, secret));
            if (liveStates.get(site.id) !== st) return;
            st.data.push('api', r, r.interfaces);
            applyExtras(site, r.vpns, {
              diskPercent: r.diskPercent,
              sessionRate: r.sessionRate,
              ...(r.sdwan ? { sdwan: r.sdwan } : {}),
            });
          } else {
            const r = await fetchSonicOsInterfaceCounters({
              host: conn.host,
              port: conn.port,
              protocol: conn.protocol,
              username: conn.username,
              password: secret,
              ignoreTlsErrors: conn.ignoreTlsErrors,
            });
            if (liveStates.get(site.id) !== st) return;
            const none = { cpuPercent: null, memoryPercent: null, activeConnections: null, maxConnections: null };
            st.data.push('api', { atMs: r.atMs, ...none }, r.interfaces);
          }
          st.apiError = null;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (st.apiError !== msg) appLog.warn(vendor, 'sync', `Leitura de banda de ${site.name} pela API falhou`, msg);
          st.apiError = msg;
          st.nextApiMs = now + 5 * 60_000;
        }
      }
      const minute = st.data.flush(Date.now());
      if (minute) {
        applyLiveReading(site, minute);
        // A primeira leitura da API só serve de base: não há o que gravar ainda
        if (minute.rates || minute.cpuPercent !== null) await storeMetric(site, sampleFromReading(site, minute));
      }
    } finally {
      st.busy = false;
    }
  }

  function liveStatus(site: FirewallSiteRecord, iface: string | null): LiveTelemetryStatus {
    const st = liveOf(site);
    const last = st.data.last && Date.now() - st.data.last.atMs < 3 * 60_000 ? st.data.last : null;
    const s = last ? sampleFromReading(site, last) : null;
    const pick = (i: 0 | 1) => (!s ? null : iface ? (s.ifaces ? (s.ifaces[iface]?.[i] ?? 0) : null) : i === 0 ? s.wanRxMbps : s.wanTxMbps);
    return {
      source: last?.source ?? null,
      at: s?.ts ?? null,
      cpuPercent: s?.cpuPercent ?? null,
      memoryPercent: s?.memoryPercent ?? null,
      activeConnections: s?.activeConnections ?? null,
      rxMbps: pick(0),
      txMbps: pick(1),
      snmpEnabled: site.connection.snmp?.enabled === true,
      snmpError: st.snmpError,
    };
  }

  async function recordMetricSample(site: FirewallSiteRecord, hasBaseline: boolean): Promise<void> {
    const wan = (site.telemetry?.interfaces || []).filter((i) => i.role !== 'internal');
    const rx = Number(wan.reduce((sum, i) => sum + i.rxMbps, 0).toFixed(2));
    const tx = Number(wan.reduce((sum, i) => sum + i.txMbps, 0).toFixed(2));
    // Sem leitura anterior recente não há taxa a calcular: grava vazio, não um 0 falso
    const known = hasBaseline || rx > 0 || tx > 0;
    const sample: MetricSample = {
      ts: new Date().toISOString(),
      cpuPercent: site.appliance.cpuPercent ?? null,
      memoryPercent: site.appliance.memoryPercent ?? null,
      activeConnections: site.appliance.activeConnections ?? null,
      wanRxMbps: known ? rx : null,
      wanTxMbps: known ? tx : null,
      ...(hasBaseline
        ? {
            ifaces: Object.fromEntries(
              (site.telemetry?.interfaces || [])
                .filter((i) => i.rxMbps > 0 || i.txMbps > 0)
                .map((i) => [i.name, [i.rxMbps, i.txMbps] as [number, number]])
            ),
          }
        : {}),
    };
    await storeMetric(site, sample);
  }

  async function storeMetric(site: FirewallSiteRecord, sample: MetricSample): Promise<void> {
    if (usePg) {
      await pgStore.insertMetric(site.id, sample).catch((err) => {
        console.error(`[${vendor}] Falha ao gravar métrica:`, err instanceof Error ? err.message : err);
      });
    } else {
      site.metrics = [...(site.metrics || []), sample].slice(-MAX_LOCAL_METRICS);
    }
  }

  async function syncSiteWithApi(
    site: FirewallSiteRecord,
    overrides?: {
      host?: string;
      port?: number;
      protocol?: 'https' | 'http';
      username?: string;
      password?: string;
      vdom?: string;
      ignoreTlsErrors?: boolean;
      savePassword?: boolean;
    }
  ): Promise<{ rulesCount: number; natsCount: number }> {
    if (isAws) {
      throw new Error('No ambiente AWS os logs entram pelas fontes S3 (aba Contas & Fontes).');
    }
    const rt = getRuntime(site);
    if (rt.syncing) {
      throw new Error('Já existe uma sincronização em andamento para este firewall.');
    }
    rt.syncing = true;
    site.lastSyncAttemptAt = new Date().toISOString();

    try {
      const host = (overrides?.host ?? site.connection.host).trim();
      const port = Number(overrides?.port ?? site.connection.port ?? 443);
      const protocol =
        (overrides?.protocol ?? site.connection.protocol) === 'http' ? 'http' : 'https';
      const username = (overrides?.username ?? site.connection.username).trim();
      const vdom = (overrides?.vdom ?? site.connection.vdom ?? 'root').trim() || 'root';
      const ignoreTlsErrors = overrides?.ignoreTlsErrors ?? site.connection.ignoreTlsErrors ?? false;
      // SSRF: o host vem do usuário (ver assertSafeApplianceTarget).
      try {
        await assertSafeApplianceTarget({ host, port, protocol });
      } catch (err) {
        if (err instanceof UnsafeOutboundUrlError) throw new Error(err.message);
        throw err;
      }
      const rawSecret = overrides?.password ? String(overrides.password) : '';
      const effectiveSecret =
        rawSecret || authManager.decryptSecret(site.connection.passwordEncrypted);

      const nextPasswordEncrypted =
        overrides?.savePassword && rawSecret
          ? authManager.encryptSecret(rawSecret)
          : rawSecret && overrides?.savePassword === false
            ? undefined
            : site.connection.passwordEncrypted ||
              (overrides?.savePassword ? authManager.encryptSecret(effectiveSecret) : undefined);

      const previousRules = site.rules;
      const previousNats = site.nats;
      const previousFormat = site.appliance.policyFormat;
      const sincePrevious = Date.now() - Date.parse(site.appliance.lastSyncAt || '');
      const hasBaseline = site.telemetry.interfaces.length > 0 && sincePrevious < 30 * 60_000;
      const hadApiBaseline =
        site.appliance.dataSource === 'api' && (previousRules.length > 0 || previousNats.length > 0);

      let nextRules: FirewallRule[];
      let nextNats: NatPolicy[];

      if (vendor === 'fortigate') {
        if (!host || !effectiveSecret) {
          throw new Error(
            'Informe o host/IP e o Token Bearer da API REST do FortiGate (ou salve o token nesta localidade).'
          );
        }

        const audit = await fetchFortiOsAudit({
          host,
          port,
          protocol,
          token: effectiveSecret,
          vdom,
          ignoreTlsErrors,
        });

        site.connection = {
          host,
          port,
          protocol,
          username: username || 'api-readonly',
          authMode: 'token',
          vdom,
          ignoreTlsErrors,
          passwordEncrypted: nextPasswordEncrypted,
          snmp: site.connection.snmp,
        };

        const nowIso = new Date().toISOString();
        nextRules = audit.rulesOk ? audit.rules : previousRules;
        if (!audit.rulesOk) {
          appLog.warn(vendor, 'sync', `${site.name}: o firewall não entregou as políticas; mantida a última lista lida`);
        }
        nextNats = [
          ...audit.nats,
          ...previousNats.filter((n) => n.sourceOrigin === 'api' && audit.natsFailed.some((prefix) => n.id.startsWith(prefix))),
        ];
        if (audit.natsFailed.length > 0) {
          appLog.warn(vendor, 'sync', `${site.name}: parte dos VIPs e NATs não foi lida; mantida a última lista lida`);
        }
        site.telemetry = deriveInterfaceThroughput(
          site.telemetry,
          site.appliance.lastSyncAt,
          audit.telemetry,
          nowIso,
          true
        );
        site.appliance = {
          model: audit.model,
          serialNumber: audit.serialNumber,
          firmware: audit.firmware,
          uptimeFormatted: audit.uptimeFormatted,
          uptimeSeconds: audit.uptimeSeconds,
          cpuPercent: audit.cpuPercent,
          memoryPercent: audit.memoryPercent,
          activeConnections: audit.activeConnections,
          maxConnections: audit.maxConnections,
          haRole: audit.haRole,
          host: `${host}:${port}`,
          lastSyncAt: nowIso,
          dataSource: 'api',
        };
      } else {
        if (!host || !username || !effectiveSecret) {
          throw new Error(
            'Informe host/IP, usuário e senha do SonicWall (ou salve a senha nesta localidade).'
          );
        }

        const audit = await fetchSonicOsAudit({
          host,
          port,
          protocol,
          username,
          password: effectiveSecret,
          ignoreTlsErrors,
        });

        site.connection = {
          host,
          port,
          protocol,
          username,
          authMode: 'basic',
          ignoreTlsErrors,
          passwordEncrypted: nextPasswordEncrypted,
          snmp: site.connection.snmp,
        };

        const nowIso = new Date().toISOString();
        nextRules = audit.rulesOk ? audit.rules : previousRules;
        nextNats = audit.natsOk ? audit.nats : previousNats;
        if (!audit.rulesOk || !audit.natsOk) {
          appLog.warn(
            vendor,
            'sync',
            `${site.name}: o firewall não entregou ${audit.rulesOk ? 'os NATs' : 'as regras'}; mantida a última lista lida`
          );
        }
        site.telemetry = deriveInterfaceThroughput(
          site.telemetry,
          site.appliance.lastSyncAt,
          audit.telemetry,
          nowIso,
          true
        );
        site.appliance = {
          model: audit.model,
          serialNumber: audit.serialNumber,
          firmware: audit.firmware,
          romVersion: audit.romVersion,
          safemodeVersion: audit.safemodeVersion,
          uptimeFormatted: audit.uptimeFormatted,
          uptimeSeconds: audit.uptimeSeconds,
          cpuPercent: audit.cpuPercent,
          memoryPercent: audit.memoryPercent,
          activeConnections: audit.activeConnections,
          maxConnections: audit.maxConnections,
          haRole: audit.haRole,
          host: `${host}:${port}`,
          lastSyncAt: nowIso,
          dataSource: 'api',
        };
      }

      // Quando a leitura das políticas muda, a primeira coleta difere em tudo sem que nada tenha mudado
      const sameFormat = previousFormat === (vendor === 'fortigate' ? FORTI_POLICY_FORMAT : POLICY_FORMAT);
      if (vendor === 'fortigate') site.appliance.policyFormat = FORTI_POLICY_FORMAT;
      if (vendor === 'sonicwall') {
        site.appliance.policyFormat = POLICY_FORMAT;
        if (!sameFormat) {
          // Registros antigos em que "tudo sumiu" ou "tudo apareceu" eram falhas de leitura
          const half = nextRules.length / 2;
          site.configChanges = site.configChanges.filter(
            (c) => half < 10 || (c.rulesRemoved < half && c.rulesAdded < half && c.rulesModified < half)
          );
        }
      }
      // Detecção de mudança de configuração entre duas coletas via API
      if (hadApiBaseline && sameFormat) {
        const details: string[] = [];
        const r = diffPolicies('regra', previousRules, nextRules, details);
        const n = diffPolicies('NAT', previousNats, nextNats, details);
        if (r.added + r.removed + r.modified + n.added + n.removed + n.modified > 0) {
          const entry: ConfigChangeEntry = {
            at: new Date().toISOString(),
            rulesAdded: r.added,
            rulesRemoved: r.removed,
            rulesModified: r.modified,
            natsAdded: n.added,
            natsRemoved: n.removed,
            natsModified: n.modified,
            details: details.slice(0, 20),
          };
          site.configChanges = [entry, ...site.configChanges].slice(0, MAX_CONFIG_CHANGES);
        }
      }

      // Preserva o uso já observado nos syslogs para as políticas que continuam existindo
      carryOverSyslogHits(previousRules, nextRules);
      carryOverSyslogHits(previousNats, nextNats);
      site.rules = nextRules;
      site.nats = nextNats;
      classifyDirty.add(site.id);

      site.lastSyncError = null;
      site.consecutiveSyncFailures = 0;
      site.updatedAt = new Date().toISOString();
      const live = liveOf(site).data;
      if (live.minute && live.isFresh(Date.now())) {
        // A leitura contínua é mais recente e completa que a média entre duas sincronizações
        applyLiveReading(site, live.minute);
      } else {
        await recordMetricSample(site, hasBaseline);
      }
      evaluateSiteAlerts(site);
      schedulePersist({ policySiteId: site.id });
      appLog.info(
        vendor,
        'sync',
        `Sincronização concluída: ${site.name} (${host}:${port})`,
        `${site.rules.length} regra(s), ${site.nats.length} NAT(s), modelo ${site.appliance.model}`
      );

      return { rulesCount: site.rules.length, natsCount: site.nats.length };
    } catch (err) {
      let failure = err;
      if (vendor === 'sonicwall') {
        // O log da recusa chega por UDP e pode ainda estar na fila de entrada
        flushUdpBuffer();
        const port = Number(overrides?.port ?? site.connection.port ?? 443);
        const startedMs = Date.parse(site.lastSyncAttemptAt || '') || Date.now() - 60_000;
        if (wasApiPasswordExpired(site.syslogs, port, startedMs)) {
          failure = new Error(
            'A senha do usuário da API expirou no SonicWall. Troque a senha no firewall e atualize-a em Localidades & Linux. A última configuração lida foi mantida.'
          );
        }
      }
      site.lastSyncError = failure instanceof Error ? failure.message : 'Erro desconhecido';
      site.consecutiveSyncFailures += 1;
      appLog.error(
        vendor,
        'sync',
        `Falha ao sincronizar ${site.name} (${site.connection.host || 'sem host'}:${site.connection.port})`,
        site.lastSyncError
      );
      schedulePersist();
      throw failure;
    } finally {
      rt.syncing = false;
    }
  }

  const configHistory =
    !isAws && usePg
      ? createConfigHistory({
          vendor,
          fetchConfig: (site, secret) =>
            vendor === 'fortigate'
              ? fetchFortiOsConfig(fortiParamsOf(site, secret))
              : fetchSonicOsConfig({
                  host: site.connection.host,
                  port: site.connection.port,
                  protocol: site.connection.protocol,
                  username: site.connection.username,
                  password: secret,
                  ignoreTlsErrors: site.connection.ignoreTlsErrors,
                }),
          router: () => router,
          pgStore,
          sites: () => Object.values(store.sites),
          siteFor,
          asyncRoute: (h) => asyncRoute(h),
          lock: (site) => getRuntime(site),
          decryptSecret: (enc) => authManager.decryptSecret(enc),
          onSnapshot: (site) => evaluateSiteAlerts(site),
        })
      : null;

  async function runScheduledSyncs(): Promise<void> {
    const now = Date.now();
    for (const site of Object.values(store.sites)) {
      if (site.autoSyncMinutes <= 0) continue;
      if (!site.connection.host || !site.connection.passwordEncrypted) continue;
      if (getRuntime(site).syncing) continue;
      const lastMs = Date.parse(site.lastSyncAttemptAt || '');
      if (Number.isFinite(lastMs) && now - lastMs < site.autoSyncMinutes * 60 * 1000) continue;
      try {
        await syncSiteWithApi(site);
      } catch (err) {
        console.warn(
          `[${vendor}] Sincronização automática de ${site.name} falhou (${site.consecutiveSyncFailures}x): ${err instanceof Error ? err.message : err}`
        );
        evaluateSiteAlerts(site);
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Rotas
  // ---------------------------------------------------------------------------

  const router = express.Router();

  // Análise de PCAP (independe do fabricante)
  const pcapRoutes = registerPcapRoutes(router, { vendor, logError: (m, d) => appLog.error(vendor, 'pcap', m, d) });

  const asyncRoute =
    (handler: (req: express.Request, res: express.Response) => Promise<void>) =>
    (req: express.Request, res: express.Response) => {
      handler(req, res).catch((err) => {
        if (err instanceof SyslogSearchTimeoutError) {
          if (!res.headersSent) {
            res.status(504).json({
              error: `${err.message}. Restrinja o período ou os filtros e tente de novo.`,
              code: 'timeout',
            });
          }
          return;
        }
        const msg = err instanceof Error ? err.message : String(err);
        appLog.error(vendor, 'api', `Erro em ${req.method} ${req.path}`, msg);
        if (!res.headersSent) {
          res.status(500).json({ error: 'Erro interno ao processar a requisição.' });
        }
      });
    };

  configHistory?.registerRoutes();

  router.get('/sites', (_req, res) => {
    res.json({
      vendor,
      activeSiteId: getActiveSite().id,
      sites: listAllSiteSummaries(),
    });
  });

  router.post('/sites', (req, res) => {
    const name = String(req.body?.name || '').trim();
    const location = String(req.body?.location || '').trim();
    const notes = String(req.body?.notes || '').trim();

    if (!name) {
      res.status(400).json({ error: 'Informe o nome da localidade ou firewall.' });
      return;
    }

    const prefix = isAws ? 'aws' : vendor === 'fortigate' ? 'fgt' : 'site';
    const id = `${prefix}-${crypto.randomUUID().slice(0, 8)}`;
    const site = createEmptySite(id, name, location);
    site.notes = notes;
    const autoSync = Number(req.body?.autoSyncMinutes);
    if (Number.isInteger(autoSync) && autoSync >= 0 && autoSync <= 1440) {
      site.autoSyncMinutes = autoSync;
    }

    const conn = req.body?.connection;
    if (conn && typeof conn === 'object') {
      const rawHost = String(conn.host || '').trim();
      const rawPassword = typeof conn.password === 'string' ? conn.password : '';
      const savePassword = Boolean(conn.savePassword);
      site.connection = {
        host: rawHost,
        port: Number(conn.port || 443),
        protocol: conn.protocol === 'http' ? 'http' : 'https',
        username:
          String(conn.username || (vendor === 'fortigate' ? 'api-readonly' : 'admin')).trim() ||
          'admin',
        passwordEncrypted:
          savePassword && rawPassword ? authManager.encryptSecret(rawPassword) : undefined,
        authMode: vendor === 'fortigate' ? 'token' : 'basic',
        vdom:
          vendor === 'fortigate'
            ? String(conn.vdom || 'root').trim() || 'root'
            : undefined,
        ignoreTlsErrors: conn.ignoreTlsErrors === true,
        aws: site.connection.aws,
        snmp: site.connection.snmp,
      };
      if (rawHost) {
        site.appliance.host = `${rawHost}:${site.connection.port}`;
      }
    }

    store.sites[site.id] = site;
    if (req.body?.select !== false) {
      store.activeSiteId = site.id;
    }
    schedulePersist({ policySiteId: site.id, alertSiteId: site.id });

    res.json({
      ok: true,
      site: toSiteSummary(site),
      overview: buildOverview(req.body?.select !== false ? site : siteFor(req)),
    });
  });

  router.put('/sites/:id', (req, res) => {
    const site = store.sites[req.params.id];
    if (!site) {
      res.status(404).json({ error: 'Localidade não encontrada.' });
      return;
    }

    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : site.name;
    if (!name) {
      res.status(400).json({ error: 'O nome da localidade não pode ficar vazio.' });
      return;
    }

    site.name = name;
    if (typeof req.body?.location === 'string') site.location = req.body.location.trim();
    if (typeof req.body?.notes === 'string') site.notes = req.body.notes.trim();

    if (req.body?.autoSyncMinutes !== undefined) {
      const minutes = Number(req.body.autoSyncMinutes);
      if (!Number.isInteger(minutes) || minutes < 0 || minutes > 1440) {
        res.status(400).json({ error: 'Intervalo de sincronização deve ficar entre 0 e 1440 minutos.' });
        return;
      }
      site.autoSyncMinutes = minutes;
    }

    const conn = req.body?.connection;
    if (conn && typeof conn === 'object') {
      const rawPassword = typeof conn.password === 'string' ? conn.password : '';
      const clearSavedPassword = Boolean(conn.clearSavedPassword);
      const savePassword = Boolean(conn.savePassword);

      let nextEncrypted = site.connection.passwordEncrypted;
      if (clearSavedPassword) {
        nextEncrypted = undefined;
      } else if (rawPassword) {
        nextEncrypted = savePassword ? authManager.encryptSecret(rawPassword) : undefined;
      }

      site.connection = {
        host: typeof conn.host === 'string' ? conn.host.trim() : site.connection.host,
        port: Number(conn.port || site.connection.port || 443),
        protocol: conn.protocol === 'http' ? 'http' : 'https',
        username:
          typeof conn.username === 'string' ? conn.username.trim() : site.connection.username,
        passwordEncrypted: nextEncrypted,
        authMode: vendor === 'fortigate' ? 'token' : 'basic',
        vdom:
          vendor === 'fortigate'
            ? typeof conn.vdom === 'string'
              ? conn.vdom.trim() || 'root'
              : site.connection.vdom || 'root'
            : undefined,
        ignoreTlsErrors: conn.ignoreTlsErrors === true,
        aws: site.connection.aws,
        snmp: site.connection.snmp,
      };
    }

    site.updatedAt = new Date().toISOString();
    schedulePersist();
    res.json({
      ok: true,
      site: toSiteSummary(site),
      overview: buildOverview(siteFor(req)),
    });
  });

  router.post('/sites/:id/select', (req, res) => {
    const site = store.sites[req.params.id];
    if (!site) {
      res.status(404).json({ error: 'Localidade não encontrada.' });
      return;
    }
    store.activeSiteId = site.id;
    schedulePersist();
    res.json({ ok: true, overview: buildOverview(site) });
  });

  router.post(
    '/sites/:id/sync',
    asyncRoute(async (req, res) => {
      const site = store.sites[req.params.id];
      if (!site) {
        res.status(404).json({ error: 'Localidade não encontrada.' });
        return;
      }
      try {
        const result = await syncSiteWithApi(site, {
          host: typeof req.body?.host === 'string' ? req.body.host : undefined,
          port: req.body?.port !== undefined ? Number(req.body.port) : undefined,
          protocol:
            req.body?.protocol === 'http'
              ? 'http'
              : req.body?.protocol === 'https'
                ? 'https'
                : undefined,
          username: typeof req.body?.username === 'string' ? req.body.username : undefined,
          password: typeof req.body?.password === 'string' ? req.body.password : undefined,
          vdom: typeof req.body?.vdom === 'string' ? req.body.vdom : undefined,
          ignoreTlsErrors:
            typeof req.body?.ignoreTlsErrors === 'boolean' ? req.body.ignoreTlsErrors : undefined,
          savePassword:
            typeof req.body?.savePassword === 'boolean' ? req.body.savePassword : undefined,
        });
        res.json({ ok: true, ...result, overview: buildOverview(siteFor(req)) });
      } catch (err) {
        const message =
          err instanceof Error ? err.message : 'Erro ao sincronizar localidade com a API.';
        res.status(502).json({ error: message });
      }
    })
  );

  router.delete('/sites/:id', (req, res) => {
    const ids = Object.keys(store.sites);
    if (ids.length <= 1) {
      res.status(400).json({ error: 'É necessário manter ao menos uma localidade configurada.' });
      return;
    }
    if (!store.sites[req.params.id]) {
      res.status(404).json({ error: 'Localidade não encontrada.' });
      return;
    }
    delete store.sites[req.params.id];
    runtimes.delete(req.params.id);
    alertBuffers.delete(req.params.id);
    liveStates.delete(req.params.id);
    overviewRankingsCache.delete(req.params.id);
    policySummaryCache.delete(req.params.id);
    udpBuffer.delete(req.params.id);
    const queued = pendingInserts.get(req.params.id);
    if (queued) {
      pendingInsertCount -= queued.length;
      pendingInserts.delete(req.params.id);
    }
    if (store.activeSiteId === req.params.id) {
      store.activeSiteId = Object.keys(store.sites)[0];
    }
    schedulePersist();
    res.json({ ok: true, overview: buildOverview(siteFor(req)) });
  });

  router.get('/overview', (req, res) => {
    res.json(buildOverview(siteFor(req)));
  });

  // --- Alertas ---------------------------------------------------------------

  router.get('/alerts', (req, res) => {
    const site = siteFor(req);
    const limit = Math.min(500, Math.max(10, Number(req.query.limit || 100)));
    res.json({
      active: getActiveAlerts(site),
      history: site.alertRecords
        .filter((r) => r.status === 'resolved')
        .sort((a, b) => (b.resolvedAt || '').localeCompare(a.resolvedAt || ''))
        .slice(0, limit),
    });
  });

  const handleAck = (acknowledge: boolean) => (req: express.Request, res: express.Response) => {
    const site = siteFor(req);
    const key = String(req.body?.key || '');
    const rec = site.alertRecords.find((r) => r.key === key && r.status !== 'resolved');
    if (!rec) {
      res.status(404).json({ error: 'Alerta não encontrado ou já resolvido.' });
      return;
    }
    rec.status = acknowledge ? 'acknowledged' : 'open';
    rec.acknowledgedBy = acknowledge ? String(res.locals.username || 'admin') : null;
    rec.acknowledgedAt = acknowledge ? new Date().toISOString() : null;
    schedulePersist({ alertSiteId: site.id });
    res.json({ ok: true, overview: buildOverview(site) });
  };

  router.post('/alerts/ack', handleAck(true));
  router.post('/alerts/unack', handleAck(false));

  router.post('/alerts/ack-all', (req, res) => {
    const site = siteFor(req);
    const now = new Date().toISOString();
    for (const rec of site.alertRecords) {
      if (rec.status === 'open') {
        rec.status = 'acknowledged';
        rec.acknowledgedBy = String(res.locals.username || 'admin');
        rec.acknowledgedAt = now;
      }
    }
    schedulePersist({ alertSiteId: site.id });
    res.json({ ok: true, overview: buildOverview(site) });
  });

  router.get('/alerts/config', (req, res) => {
    res.json(normalizeAlertSettings(siteFor(req).alertSettings));
  });

  router.post('/alerts/config', (req, res) => {
    const site = siteFor(req);
    const nextSettings = normalizeAlertSettings({
      ...normalizeAlertSettings(site.alertSettings),
      ...(req.body && typeof req.body === 'object' ? req.body : {}),
    });
    site.alertSettings = nextSettings;
    site.updatedAt = new Date().toISOString();
    evaluateSiteAlerts(site);
    schedulePersist();
    res.json({
      ok: true,
      alertSettings: nextSettings,
      overview: buildOverview(site),
    });
  });

  // --- Notificações ----------------------------------------------------------

  const publicNotificationConfig = (res: express.Response) =>
    toPublicNotificationConfig(getNotificationSettings(), emailAlerts.status(), res.locals.role !== 'viewer');

  router.get(
    '/notifications/config',
    asyncRoute(async (_req, res) => {
      await refreshNotificationSettings();
      res.json(publicNotificationConfig(res));
    })
  );

  router.post(
    '/notifications/config',
    asyncRoute(async (req, res) => {
      await refreshNotificationSettings();
      const prev = getNotificationSettings();
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const next: NotificationSettings = { ...prev };

      if (typeof body.enabled === 'boolean') next.enabled = body.enabled;
      if (body.minSeverity === 'warning' || body.minSeverity === 'critical') {
        next.minSeverity = body.minSeverity;
      }
      if (typeof body.notifyOnResolve === 'boolean') next.notifyOnResolve = body.notifyOnResolve;

      if (body.clearWebhook) {
        next.webhookUrlEncrypted = '';
      } else if (typeof body.webhookUrl === 'string' && body.webhookUrl.trim()) {
        try {
          const parsedUrl = await assertSafeOutboundUrl(body.webhookUrl.trim(), {
            allowLoopback: process.env.ALLOW_LOCAL_WEBHOOKS === 'true',
            resolveDns: false,
            label: 'webhook',
          });
          next.webhookUrlEncrypted = authManager.encryptSecret(parsedUrl.toString());
        } catch (err) {
          const msg = err instanceof UnsafeOutboundUrlError ? err.message : 'URL de webhook inválida.';
          res.status(400).json({ error: msg });
          return;
        }
      }

      if (body.clearTelegram) {
        next.telegramBotTokenEncrypted = '';
        next.telegramChatId = '';
      } else {
        if (typeof body.telegramBotToken === 'string' && body.telegramBotToken.trim()) {
          next.telegramBotTokenEncrypted = authManager.encryptSecret(body.telegramBotToken.trim());
        }
        if (typeof body.telegramChatId === 'string') {
          next.telegramChatId = body.telegramChatId.trim();
        }
      }

      await saveNotificationSettings(next);
      res.json(publicNotificationConfig(res));
    })
  );

  router.post(
    '/notifications/email',
    asyncRoute(async (req, res) => {
      await refreshNotificationSettings();
      const prev = getNotificationSettings();
      const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
      let email: NotificationSettings['email'];
      try {
        email = await mergeEmailSettings(prev.email, body, (plain) => authManager.encryptSecret(plain));
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Configuração de e-mail inválida.' });
        return;
      }
      await saveNotificationSettings({ ...prev, email });
      emailAlerts.retryNow();
      res.json(publicNotificationConfig(res));
    })
  );

  router.post(
    '/notifications/email/test',
    asyncRoute(async (_req, res) => {
      await refreshNotificationSettings();
      const { email } = getNotificationSettings();
      if (!isEmailConfigured(email)) {
        res.status(400).json({ error: 'Preencha e salve servidor, remetente e destinatários antes de testar.' });
        return;
      }
      const text = 'Teste do NetAnalyzer: o envio de alertas por e-mail está funcionando.';
      try {
        const rejected = await sendEmail(email, authManager.decryptSecret(email.passwordEncrypted), {
          id: crypto.randomUUID(),
          subject: '[NetAnalyzer] Teste de e-mail',
          text,
          html: `<p style="font-family:Arial,sans-serif">${text}</p>`,
        });
        emailAlerts.retryNow();
        res.json({ ok: true, rejected });
      } catch (err) {
        res.status(502).json({ error: err instanceof Error ? err.message : 'Falha ao enviar o e-mail de teste.' });
      }
    })
  );

  router.post(
    '/notifications/test',
    asyncRoute(async (req, res) => {
      const site = siteFor(req);
      const channels = notificationChannels(getNotificationSettings());
      if (!channels.webhookUrl && !(channels.telegramBotToken && channels.telegramChatId)) {
        res.status(400).json({ error: 'Configure um webhook ou o Telegram antes de testar.' });
        return;
      }
      const errors = await sendNotification(channels, {
        kind: 'test',
        vendor,
        siteName: site.name,
        alerts: [],
      });
      if (errors.length > 0) {
        res.status(502).json({ error: errors.join(' | ') });
        return;
      }
      res.json({ ok: true });
    })
  );

  // --- Métricas --------------------------------------------------------------

  async function metricSeries(site: FirewallSiteRecord, hours: number, iface: string | null) {
    const sinceIso = new Date(Date.now() - hours * HOUR_MS).toISOString();
    const bucketSeconds = metricBucketSeconds(hours);
    const samples = usePg
      ? await pgStore.loadMetricSeries(site.id, sinceIso, bucketSeconds, iface)
      : bucketMetrics((site.metrics || []).filter((m) => m.ts >= sinceIso), bucketSeconds, iface);
    return { bucketSeconds, samples };
  }

  async function interfaceUsage(site: FirewallSiteRecord, hours: number) {
    const bucketSeconds = usageBucketSeconds(hours);
    const sinceIso = new Date(Date.now() - hours * HOUR_MS).toISOString();
    const load = async () => {
      if (usePg) return pgStore.loadInterfaceBuckets(site.id, sinceIso, bucketSeconds);
      const samples = (site.metrics || []).filter((m) => m.ts >= sinceIso && m.ifaces);
      const at = (iso: string) => Math.floor(Date.parse(iso) / 1000 / bucketSeconds) * bucketSeconds * 1000;
      return { rows: bucketInterfaces(samples, bucketSeconds), times: [...new Set(samples.map((m) => at(m.ts)))] };
    };
    const { rows, times } = await load();
    return { bucketSeconds, interfaces: summarizeInterfaces(rows, times, bucketSeconds) };
  }

  /** O histórico muda devagar e a consulta pesa no disco: vale por 5 min entre uma pergunta e outra. */
  const resourceHistoryCache = new Map<string, { at: number; data: Promise<ResourceHistory> }>();

  async function loadResourceHistory(site: FirewallSiteRecord): Promise<ResourceHistory> {
    const day = (await metricSeries(site, 24, null)).samples;
    const week = (await metricSeries(site, 168, null)).samples;
    const month = (await metricSeries(site, 720, null)).samples;
    const usageDay = (await interfaceUsage(site, 24)).interfaces;
    const usageWeek = (await interfaceUsage(site, 168)).interfaces;
    return {
      day,
      periods: [
        { label: 'Últimas 24 h', samples: day },
        { label: 'Últimos 7 dias', samples: week },
        { label: 'Últimos 30 dias', samples: month },
      ],
      usage: [
        { label: 'últimas 24 h', list: usageDay },
        { label: 'últimos 7 dias', list: usageWeek },
      ],
    };
  }

  async function resourceContext(site: FirewallSiteRecord): Promise<string> {
    let entry = resourceHistoryCache.get(site.id);
    if (!entry || Date.now() - entry.at > 5 * 60_000) {
      entry = { at: Date.now(), data: loadResourceHistory(site) };
      resourceHistoryCache.set(site.id, entry);
      const created = entry;
      created.data.catch((err: unknown) => {
        if (resourceHistoryCache.get(site.id) === created) resourceHistoryCache.delete(site.id);
        appLog.warn(vendor, 'ai', 'Histórico de consumo indisponível para a IA', err instanceof Error ? err.message : String(err));
      });
    }
    // Banco lento ou com erro não pode impedir a resposta: a IA é avisada de que falta o histórico
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), 20_000);
    });
    const history = await Promise.race([entry.data.catch(() => null), timeout]);
    clearTimeout(timer);
    return buildResourceContext(liveStatus(site, null), site.telemetry?.interfaces || [], history);
  }

  router.get(
    '/metrics',
    asyncRoute(async (req, res) => {
      const site = siteFor(req);
      const hours = Math.min(720, Math.max(1, Number(req.query.hours || 24)));
      const rawIface = typeof req.query.iface === 'string' ? req.query.iface.trim().slice(0, 40) : '';
      const iface = rawIface || null;
      const { bucketSeconds, samples } = await metricSeries(site, hours, iface);
      res.json({ hours, bucketSeconds, samples, live: liveStatus(site, iface), sync: toSyncStatus(site) });
    })
  );

  router.get(
    '/metrics/interfaces',
    asyncRoute(async (req, res) => {
      const site = siteFor(req);
      const hours = Math.min(720, Math.max(1, Number(req.query.hours) || 24));
      res.json({ hours, ...(await interfaceUsage(site, hours)) });
    })
  );

  router.get('/metrics/live', (req, res) => {
    const iface = typeof req.query.iface === 'string' ? req.query.iface.trim().slice(0, 40) : '';
    res.json(liveStatus(siteFor(req), iface || null));
  });

  // Salva e já testa: a resposta diz o que o firewall devolveu
  router.put(
    '/snmp',
    asyncRoute(async (req, res) => {
      const site = siteFor(req);
      if (isAws) {
        res.status(400).json({ error: 'A leitura por SNMP vale só para firewalls.' });
        return;
      }
      const b = (req.body ?? {}) as Record<string, unknown>;
      const prev = site.connection.snmp;
      const port = Number(b.port ?? 161);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        res.status(400).json({ error: 'Porta SNMP inválida.' });
        return;
      }
      const secret = (v: unknown, saved?: string) =>
        typeof v === 'string' && v ? authManager.encryptSecret(v) : saved;
      const next: SnmpConfigStored = {
        enabled: b.enabled === true,
        version: b.version === '2c' ? '2c' : '3',
        port,
        user: String(b.user ?? prev?.user ?? '').trim(),
        level: b.level === 'authNoPriv' ? 'authNoPriv' : 'authPriv',
        authProtocol: b.authProtocol === 'md5' ? 'md5' : b.authProtocol === 'sha256' ? 'sha256' : 'sha',
        privProtocol: b.privProtocol === 'des' ? 'des' : 'aes',
        communityEncrypted: secret(b.community, prev?.communityEncrypted),
        authKeyEncrypted: secret(b.authKey, prev?.authKeyEncrypted),
        privKeyEncrypted: secret(b.privKey, prev?.privKeyEncrypted),
      };
      if (next.enabled) {
        const missing =
          next.version === '2c'
            ? !next.communityEncrypted && 'a community'
            : (!next.user && 'o usuário') ||
              (!next.authKeyEncrypted && 'a senha de autenticação') ||
              (next.level === 'authPriv' && !next.privKeyEncrypted && 'a senha de criptografia');
        if (missing) {
          res.status(400).json({ error: `Informe ${missing} do SNMP.` });
          return;
        }
      }
      site.connection = { ...site.connection, snmp: next };
      liveStates.delete(site.id);
      site.updatedAt = new Date().toISOString();
      schedulePersist();
      if (!next.enabled) {
        res.json({ ok: true, test: null, overview: buildOverview(site) });
        return;
      }
      try {
        const r = await readSnmp(site);
        res.json({
          ok: true,
          test: {
            cpuPercent: r.cpuPercent,
            memoryPercent: r.memoryPercent,
            activeConnections: r.activeConnections,
            interfaces: r.interfaces.length,
          },
          overview: buildOverview(site),
        });
      } catch (err) {
        res.json({ ok: true, testError: err instanceof Error ? err.message : String(err), overview: buildOverview(site) });
      }
    })
  );

  // --- Retenção --------------------------------------------------------------

  router.get('/retention', (req, res) => {
    res.json(buildOverview(siteFor(req)).retention);
  });

  router.post(
    '/retention',
    asyncRoute(async (req, res) => {
      const site = siteFor(req);
      const days = Number(req.body?.retentionDays);
      if (!Number.isInteger(days) || days < 1 || days > 365) {
        res.status(400).json({ error: 'Informe um período de retenção entre 1 e 365 dias.' });
        return;
      }
      site.retentionDays = days;
      site.updatedAt = new Date().toISOString();
      const purged = await purgeExpiredSyslogsForSite(site, true);
      schedulePersist();
      const overview = buildOverview(site);
      res.json({ ok: true, purged, retention: overview.retention, overview });
    })
  );

  router.post(
    '/retention/purge',
    asyncRoute(async (req, res) => {
      const site = siteFor(req);
      const purged = await purgeExpiredSyslogsForSite(site, true);
      const overview = buildOverview(site);
      res.json({ ok: true, purged, retention: overview.retention, overview });
    })
  );

  // --- Inteligência offline, Relatórios, Radares e Behavior ------------------

  const intel = createIntel(dataDir);
  void intel.start().catch(() => undefined);
  const cachedAggregate = createAggregateCache(flushForRead);

  const reportsRoutes = registerReportsRoutes({
    router,
    vendor,
    isAws,
    usePg,
    dataDir,
    pgStore,
    intel,
    getStore: () => store,
    siteFor,
    buildOverview,
    flushPendingInserts: flushForRead,
    schedulePersist: () => schedulePersist(),
    asyncRoute,
  });

  registerRadarAndBehaviorRoutes({
    router,
    isAws,
    usePg,
    memoryWindow: MEMORY_WINDOW,
    pgStore,
    intel,
    siteFor,
    flushPendingInserts: flushForRead,
    asyncRoute,
    cachedAggregate,
  });

  registerTroubleshootingRoutes({ router, intel, siteFor, asyncRoute });

  // --- Syslogs ---------------------------------------------------------------

  router.get(
    '/syslogs',
    asyncRoute(async (req, res) => {
      const site = siteFor(req);
      const search = String(req.query.q || '').trim().toLowerCase();
      const srcIp = String(req.query.srcIp || '').trim().toLowerCase();
      const dstIp = String(req.query.dstIp || '').trim().toLowerCase();
      const rule = String(req.query.rule || '').trim().toLowerCase().slice(0, 200);
      const action = String(req.query.action || 'all').toLowerCase();
      const severity = String(req.query.severity || 'all').toLowerCase();
      const device = String(req.query.device || 'all').trim();
      const portSpec = parsePortFilter(req.query.dstPort);
      if (portSpec === null) {
        res.status(400).json({ error: 'Filtro de porta inválido. Use números de 0 a 65535, listas (80,443) ou intervalos (8000-8100).' });
        return;
      }
      const httpFilter = parseHttpFilter(req.query as Record<string, unknown>);
      const categoryParam = String(req.query.category || '').trim();
      const category = Object.values(KIND_CATEGORY).includes(categoryParam) ? categoryParam : '';
      const minutesRaw = Number(req.query.minutes ?? 0);
      const minutes = Number.isFinite(minutesRaw) && minutesRaw > 0 ? Math.min(43200, Math.floor(minutesRaw)) : 0;
      // Período absoluto (busca histórica) tem prioridade sobre "últimos N minutos"
      const isoParam = (v: unknown) => (typeof v === 'string' && v && !Number.isNaN(Date.parse(v)) ? new Date(v).toISOString() : undefined);
      const fromIso = isoParam(req.query.from);
      const untilIso = isoParam(req.query.to);
      const sinceIso = fromIso ?? (minutes > 0 ? new Date(Date.now() - minutes * 60 * 1000).toISOString() : undefined);
      const limit = Math.min(1000, Math.max(10, Number(req.query.limit || 250)));
      const offset = Math.max(0, Math.floor(Number(req.query.offset || 0)) || 0);
      const cursor = decodeSyslogCursor(req.query.cursor);
      const skipCount = req.query.count === '0' || Boolean(cursor);
      const countOnly = req.query.countOnly === '1';
      const total = getRuntime(site).total;

      const deviceMap = new Map<string, string>();
      for (const ev of site.syslogs) {
        const host = ev.firewallHost && ev.firewallHost !== '-' ? ev.firewallHost : '';
        const sn = ev.serialNumber && ev.serialNumber !== '-' ? ev.serialNumber : '';
        const id = host || sn;
        if (!id || deviceMap.has(id)) continue;
        const label = host && sn && host !== sn ? `${host} (${sn})` : id;
        deviceMap.set(id, label);
      }
      const devices = Array.from(deviceMap.entries())
        .map(([id, label]) => ({ id, label }))
        .sort((a, b) => a.label.localeCompare(b.label));

      if (usePg) {
        // Busca em todo o histórico retido, direto no banco
        await flushForRead();
        const filters = {
          search,
          srcIp,
          dstIp,
          rule: rule || undefined,
          action,
          severity,
          device,
          dstPorts: portSpec.ranges,
          category: category || undefined,
          http: httpFilter ?? undefined,
          sinceIso,
          untilIso,
        };
        let result: Awaited<ReturnType<typeof pgStore.querySyslogs>>;
        try {
          if (countOnly) {
            const c = await pgStore.countSyslogs(site.id, filters);
            res.json({ total, ...c });
            return;
          }
          result = await pgStore.querySyslogs(site.id, { ...filters, cursor, skipCount, limit, offset });
        } catch (err) {
          if (err instanceof SyslogSearchTimeoutError) {
            res.status(504).json({
              error: `${err.message}. Restrinja o período ou os filtros e tente de novo.`,
              code: 'timeout',
            });
            return;
          }
          throw err;
        }
        res.json({
          total,
          matched: result.matched,
          matchedCapped: result.matchedCapped,
          events: result.events,
          nextCursor: result.nextCursor,
          devices,
          offset,
          limit,
        });
        return;
      }

      const filtered = site.syslogs.filter((ev) => {
        if (action !== 'all') {
          if (action === 'blocked') {
            if (!isBlockedAction(ev.action)) return false;
          } else if (ev.action !== action) {
            return false;
          }
        }
        if (severity !== 'all' && ev.severity !== severity) return false;
        if (sinceIso && ev.ingestedAt && ev.ingestedAt < sinceIso) return false;
        if (untilIso && ev.ingestedAt && ev.ingestedAt >= untilIso) return false;
        if (device !== 'all' && ev.firewallHost !== device && ev.serialNumber !== device) {
          return false;
        }
        if (srcIp && !ipMatches(ev.srcIp, srcIp)) return false;
        if (dstIp && !ipMatches(ev.dstIp, dstIp)) return false;
        if (rule && !(ev.ruleRef ?? '').toLowerCase().includes(rule) && !(ev.natRuleRef ?? '').toLowerCase().includes(rule)) return false;
        if (hasPortFilter(portSpec) && !portMatches(portSpec, ev.dstPort)) return false;
        if (category && ev.categoryName !== category) return false;
        if (httpFilter && !httpFilterMatches(ev, httpFilter)) return false;
        if (search && !buildSyslogSearchText(ev).includes(search)) return false;
        return true;
      });

      if (countOnly) {
        res.json({ total, matched: filtered.length, matchedCapped: false });
        return;
      }
      res.json({
        total,
        matched: filtered.length,
        matchedCapped: false,
        nextCursor: null,
        events: filtered.slice(offset, offset + limit),
        devices,
        offset,
        limit,
      });
    })
  );

  // Linhas que os analisadores não entenderam (agrupadas por forma), para ampliar a cobertura
  router.get('/syslogs/unrecognized', (_req, res) => {
    res.json(unrecognized.snapshot());
  });

  router.delete('/syslogs/unrecognized', (_req, res) => {
    unrecognized.clear();
    res.json(unrecognized.snapshot());
  });

  router.get(
    '/syslogs/ip-consumption',
    asyncRoute(async (req, res) => {
      const site = siteFor(req);
      const ip = typeof req.query.ip === 'string' ? req.query.ip.trim() : '';
      const windowMinutes = Math.max(
        1,
        Math.min(1440, Math.floor(Number(req.query.windowMinutes || 15)) || 15)
      );
      const nowMs = Date.now();
      const cutoffIso = new Date(nowMs - windowMinutes * 60 * 1000).toISOString();

      let events = site.syslogs;
      if (usePg) {
        await flushForRead();
        const oldestInMemory =
          site.syslogs.length > 0 ? site.syslogs[site.syslogs.length - 1]?.ingestedAt : null;
        if (
          ip ||
          !oldestInMemory ||
          oldestInMemory > cutoffIso
        ) {
          events = await pgStore.querySyslogsSince(site.id, cutoffIso, ip || undefined, 50_000);
        }
      }

      const report = computeIpConsumption(events, ip, windowMinutes, nowMs);
      res.json(report);
    })
  );

  router.post(
    '/syslogs/ingest',
    asyncRoute(async (req, res) => {
      const site = siteFor(req);
      const rawText = typeof req.body === 'string' ? req.body : String(req.body?.content || '');
      const source = (
        typeof req.body === 'object' && req.body?.source === 'paste' ? 'paste' : 'upload'
      ) as SyslogEvent['source'];
      const replace = Boolean(typeof req.body === 'object' && req.body?.replace);

      if (!rawText.trim()) {
        res.status(400).json({ error: 'Conteúdo de syslog vazio.' });
        return;
      }

      const awsKind = isAws ? detectAwsType(rawText) : null;
      if (isAws && !awsKind) {
        res.status(422).json({
          error:
            'Formato AWS não reconhecido. Envie VPC Flow Logs (texto com cabeçalho), AWS WAF (JSON por linha) ou ALB (texto do access log).',
        });
        return;
      }
      const onSkip = (line: string) => unrecognized.record(line, source as UnrecognizedSource);
      const parsed = isAws
        ? parseAwsObject(awsKind!, rawText, { onSkip }).events.map((e) => ({ ...e, source }))
        : vendor === 'fortigate'
          ? parseFortiGateSyslog(rawText, source, onSkip)
          : parseSonicWallSyslog(rawText, source, onSkip);

      if (parsed.length === 0) {
        res.status(422).json({
          error:
            vendor === 'fortigate'
              ? 'Nenhuma linha válida de syslog FortiOS (key=value) foi reconhecida.'
              : 'Nenhuma linha válida de syslog SonicWall foi reconhecida.',
        });
        return;
      }

      if (replace) await clearSyslogs(site);

      const added = appendSyslogsToSite(site, parsed);
      evaluateSiteAlerts(site);
      res.json({ added, total: getRuntime(site).total, overview: buildOverview(site) });
    })
  );

  router.delete(
    '/syslogs',
    asyncRoute(async (req, res) => {
      const site = siteFor(req);
      await clearSyslogs(site);
      // Recomeço completo: alertas e métricas anteriores também saem
      site.alertRecords = [];
      site.metrics = [];
      if (usePg) await pgStore.deleteMetrics(site.id);
      evaluateSiteAlerts(site);
      pendingPolicySiteIds.add(site.id);
      pendingAlertSiteIds.add(site.id);
      await persistNow();
      res.json({ ok: true, overview: buildOverview(site) });
    })
  );

  // --- Políticas -------------------------------------------------------------

  router.get('/rules', (req, res) => {
    const site = siteFor(req);
    ensureClassified(site);
    res.json({ rules: site.rules, appliance: site.appliance, hitsObservedSince: site.hitsObservedSince });
  });

  router.get('/nats', (req, res) => {
    const site = siteFor(req);
    ensureClassified(site);
    res.json({ nats: site.nats, appliance: site.appliance, hitsObservedSince: site.hitsObservedSince });
  });

  router.post('/config/import', (req, res) => {
    const site = siteFor(req);
    const content = String(req.body?.content || '');
    const filename = String(req.body?.filename || 'config');
    if (!content.trim()) {
      res.status(400).json({ error: 'Arquivo de configuração vazio.' });
      return;
    }

    if (vendor === 'fortigate') {
      res.status(422).json({
        error:
          'No módulo FortiGate, conecte diretamente via API REST do FortiOS (/api/v2) na aba Localidades & Conexão ou envie logs via Syslog UDP (5515).',
      });
      return;
    }

    let nextRules: FirewallRule[];
    let nextNats: NatPolicy[];

    const trimmed = content.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const result = parseSonicOsJson(JSON.parse(trimmed), 'json');
        nextRules = result.rules;
        nextNats = result.nats;
        site.appliance = {
          model: 'Exportação SonicOS JSON',
          serialNumber: '-',
          firmware: 'JSON Import',
          host: filename,
          lastSyncAt: new Date().toISOString(),
          dataSource: 'json',
        };
      } catch {
        res.status(400).json({ error: 'JSON inválido ao importar configuração.' });
        return;
      }
    } else {
      const expResult = parseSonicWallExp(content);
      if (expResult.rules.length === 0 && expResult.nats.length === 0) {
        res.status(422).json({
          error:
            'Não foram encontradas políticas de firewall ou NAT neste arquivo. Envie um arquivo .exp do SonicWall ou JSON exportado da API SonicOS.',
        });
        return;
      }
      nextRules = expResult.rules;
      nextNats = expResult.nats;
      site.appliance = {
        model: expResult.model || 'Arquivo .exp SonicWall',
        serialNumber: expResult.serialNumber || '-',
        firmware: expResult.firmware || 'Config Export (.exp)',
        host: filename,
        lastSyncAt: new Date().toISOString(),
        dataSource: 'exp',
      };
    }

    // Conta o uso das novas políticas sobre os eventos recentes já em memória
    accumulateSyslogHits(nextRules, nextNats, site.syslogs);
    site.rules = nextRules;
    site.nats = nextNats;
    if (site.syslogs.length > 0 && !site.hitsObservedSince) {
      site.hitsObservedSince = new Date().toISOString();
    }
    classifyDirty.add(site.id);

    site.telemetry = { ...EMPTY_TELEMETRY };
    site.updatedAt = new Date().toISOString();
    evaluateSiteAlerts(site);
    schedulePersist({ policySiteId: site.id });
    res.json({
      rulesCount: nextRules.length,
      natsCount: nextNats.length,
      overview: buildOverview(site),
    });
  });

  const handleAuditConnect = asyncRoute(async (req, res) => {
    const targetSiteId = typeof req.body?.siteId === 'string' ? req.body.siteId : '';
    const site = store.sites[targetSiteId] || siteFor(req);
    const host = String(req.body?.host ?? site.connection.host ?? '').trim();
    const port = Number(req.body?.port ?? site.connection.port ?? 443);
    const protocol = (req.body?.protocol ?? site.connection.protocol) === 'http' ? 'http' : 'https';
    const username = String(req.body?.username ?? site.connection.username ?? '').trim();
    const password = String(req.body?.password || '');
    const vdom = typeof req.body?.vdom === 'string' ? req.body.vdom : site.connection.vdom;
    const ignoreTlsErrors = req.body?.ignoreTlsErrors === true;
    const savePassword = Boolean(req.body?.savePassword);

    try {
      const result = await syncSiteWithApi(site, {
        host,
        port,
        protocol,
        username,
        password,
        vdom,
        ignoreTlsErrors,
        savePassword,
      });
      res.json({ ok: true, ...result, overview: buildOverview(site) });
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Erro ao consultar a API REST do firewall.';
      res.status(502).json({ error: message });
    }
  });

  router.post('/firewall/audit', handleAuditConnect);
  router.post('/sonicwall/audit', handleAuditConnect);

  // --- Receptor UDP ----------------------------------------------------------

  router.get('/syslog-server/status', (_req, res) => {
    res.json(getUdpStatus());
  });

  router.post(
    '/syslog-server/start',
    asyncRoute(async (req, res) => {
      const port = Number(req.body?.port || defaultPort);
      const bindAddress = String(req.body?.bindAddress || '0.0.0.0');
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        res.status(400).json({ error: 'Porta UDP inválida.' });
        return;
      }
      try {
        await udpReceiver.start(port, bindAddress);
        // Lembra a escolha: o receptor volta sozinho após reiniciar o serviço
        store.udpListener = { enabled: true, port, bindAddress };
        schedulePersist();
        res.json(getUdpStatus());
      } catch (err) {
        const message =
          err instanceof Error
            ? `Não foi possível abrir a porta UDP ${port}: ${err.message}. No Linux, portas < 1024 exigem privilégio root/cap_net_bind_service (tente ${defaultPort}).`
            : 'Falha ao iniciar receptor UDP.';
        res.status(500).json({ error: message });
      }
    })
  );

  router.post(
    '/syslog-server/stop',
    asyncRoute(async (_req, res) => {
      await udpReceiver.stop();
      flushUdpBuffer();
      store.udpListener = { ...(store.udpListener || defaultUdpConfig()), enabled: false };
      schedulePersist();
      res.json(getUdpStatus());
    })
  );

  router.post(
    '/syslog-server/test-packet',
    asyncRoute(async (req, res) => {
      try {
        await udpReceiver.sendTestPacket();
        await new Promise((r) => setTimeout(r, 120));
        flushUdpBuffer();
        res.json({ ok: true, status: getUdpStatus(), overview: buildOverview(siteFor(req)) });
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Erro ao enviar pacote UDP de teste.';
        res.status(400).json({ error: message });
      }
    })
  );

  // --- AWS: fontes de log em S3 -------------------------------------------------------------

  const awsIngestor = createAwsIngestor({
    decryptSecret: (enc) => authManager.decryptSecret(enc),
    append: (site, events) => appendSyslogsToSite(site, events),
    persist: () => schedulePersist(),
    recordSkipped: (line) => unrecognized.record(line, 's3'),
    log: {
      info: (m) => appLog.info(vendor, 'aws', m),
      error: (m, d) => appLog.error(vendor, 'aws', m, d),
    },
  });
  let awsRunning = false;

  if (isAws) {
    registerAwsCloudRoutes({
      router,
      vendor,
      usePg,
      memoryWindow: MEMORY_WINDOW,
      pgStore,
      authManager,
      intel,
      awsIngestor,
      siteFor,
      schedulePersist: () => schedulePersist(),
      asyncRoute,
      cachedAggregate,
    });
  }

  // --- Dados de exemplo / limpeza -------------------------------------------

  router.post(
    '/sample/load',
    asyncRoute(async (req, res) => {
      const site = siteFor(req);
      if (isAws) {
        const demo = createAwsSampleDataset();
        await clearSyslogs(site);
        site.appliance = {
          model: 'AWS',
          serialNumber: '-',
          firmware: 'sa-east-1',
          host: 'sa-east-1',
          lastSyncAt: new Date().toISOString(),
          dataSource: 'sample',
        };
        site.rules = [];
        site.nats = [];
        site.telemetry = { ...EMPTY_TELEMETRY };
        site.alertRecords = [];
        site.configChanges = [];
        const aws = site.connection.aws ?? defaultAwsConfig();
        aws.region = 'sa-east-1';
        aws.sources = demo.sources;
        site.connection.aws = aws;
        appendSyslogsToSite(site, demo.events);
        evaluateSiteAlerts(site);
        schedulePersist({ policySiteId: site.id, alertSiteId: site.id });
        res.json({ ok: true, overview: buildOverview(site) });
        return;
      }
      const sample =
        vendor === 'fortigate' ? createFortiGateSampleDataset() : createSampleDataset();
      await clearSyslogs(site);
      site.appliance = sample.appliance;
      site.rules = sample.rules.map((r) => ({ ...r, syslogHits: 0, lastHitAt: null }));
      site.nats = sample.nats.map((n) => ({ ...n, syslogHits: 0, lastHitAt: null }));
      site.telemetry = sample.telemetry;
      site.alertRecords = [];
      site.configChanges = [];
      classifyDirty.add(site.id);
      // O dataset vem com o mais recente primeiro; a ingestão espera ordem cronológica
      appendSyslogsToSite(site, [...sample.syslogs].reverse());
      evaluateSiteAlerts(site);
      schedulePersist({ policySiteId: site.id, alertSiteId: site.id });
      res.json({ ok: true, overview: buildOverview(site) });
    })
  );

  router.post(
    '/data/clear',
    asyncRoute(async (req, res) => {
      const site = siteFor(req);
      await clearSyslogs(site);
      site.appliance = {
        model: 'Nenhum appliance sincronizado',
        serialNumber: '-',
        firmware: '-',
        host: site.connection.host ? `${site.connection.host}:${site.connection.port}` : '-',
        lastSyncAt: null,
        dataSource: 'none',
      };
      site.lastPurgedCount = 0;
      site.rules = [];
      site.nats = [];
      site.telemetry = { ...EMPTY_TELEMETRY };
      site.alertRecords = [];
      site.configChanges = [];
      site.metrics = [];
      site.lastSyncError = null;
      site.consecutiveSyncFailures = 0;
      site.updatedAt = new Date().toISOString();
      schedulePersist({ policySiteId: site.id, alertSiteId: site.id });
      res.json({ ok: true, overview: buildOverview(site) });
    })
  );

  router.post('/export/cli', (req, res) => {
    const site = siteFor(req);
    ensureClassified(site);
    const ruleIds = Array.isArray(req.body?.ruleIds) ? (req.body.ruleIds as string[]) : [];
    const natIds = Array.isArray(req.body?.natIds) ? (req.body.natIds as string[]) : [];
    const mode = req.body?.mode === 'delete' ? 'delete' : 'disable';

    const selectedRules = site.rules.filter((r) => ruleIds.includes(r.id));
    const selectedNats = site.nats.filter((n) => natIds.includes(n.id));
    const script =
      vendor === 'fortigate'
        ? generateFortiOsCli(selectedRules, selectedNats, mode)
        : generateSonicOsCli(selectedRules, selectedNats, mode);

    res.json({ script });
  });

  // --- IA e logs da aplicação ------------------------------------------------

  registerAiAndLogsRoutes({
    router,
    vendor,
    usePg,
    pgStore,
    authManager,
    getStore: () => store,
    siteFor,
    buildOverview,
    resourceContext,
    schedulePersist: () => schedulePersist(),
    asyncRoute,
  });

  // ---------------------------------------------------------------------------
  // Ciclo de vida
  // ---------------------------------------------------------------------------

  const timers: NodeJS.Timeout[] = [];
  let scheduledSyncRunning = false;

  async function init(): Promise<void> {
    const t0 = Date.now();
    const lap = (label: string) =>
      appLog.info(vendor, 'boot', `${label} (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
    if (isAws && usePg) {
      try {
        const n = await pgStore.redactStoredSecrets();
        if (n > 0) appLog.info(vendor, 'boot', `Segredos redigidos em ${n} log(s) antigo(s) (Authorization, cookies, tokens de URL)`);
      } catch (err) {
        console.error(`[${vendor}] Falha ao redigir segredos de logs antigos:`, err);
      }
    }
    await loadStoreFromStorage();
    await emailAlerts.init();
    lap('Dados carregados do armazenamento');
    if (usePg) {
      const sites = Object.values(store.sites);
      for (const site of sites) alertSeeding.add(site.id);
      void (async () => {
        for (const site of sites) await seedAlertBuffer(site);
        lap('Janela de alertas carregada');
      })();
    }
    // Limpeza de retenção e primeira avaliação de alertas rodam em segundo plano: com milhões de
    // syslogs acumulados elas levam minutos e não devem segurar a inicialização da API.
    void (async () => {
      try {
        await purgeExpiredAcrossAllSites();
        lap('Limpeza de retenção concluída');
        await evaluateAllSites();
        lap('Alertas avaliados');
      } catch (err) {
        console.error(`[${vendor}] Falha na manutenção inicial:`, err);
      }
    })();

    timers.push(setInterval(flushUdpBuffer, 250));
    timers.push(setInterval(() => void flushPendingInserts(), 1000));
    timers.push(setInterval(() => void evaluateAllSites(), 15_000));
    if (!isAws) {
      timers.push(
        setInterval(() => {
          for (const site of Object.values(store.sites)) {
            void pollLive(site).catch((err) =>
              console.error(`[${vendor}] Falha na leitura contínua:`, err instanceof Error ? err.message : err)
            );
          }
        }, 15_000)
      );
    }
    if (isAws) {
      timers.push(
        setInterval(() => {
          if (awsRunning) return;
          awsRunning = true;
          void Promise.all(Object.values(store.sites).map((s) => awsIngestor.runDue(s))).finally(() => {
            awsRunning = false;
          });
        }, 15_000)
      );
    }
    timers.push(
      setInterval(() => {
        if (scheduledSyncRunning) return;
        scheduledSyncRunning = true;
        void runScheduledSyncs()
          .then(() => configHistory?.runDue())
          .finally(() => {
          scheduledSyncRunning = false;
        });
      }, 30_000)
    );

    const udp = store.udpListener || defaultUdpConfig();
    if (udp.enabled) {
      try {
        await udpReceiver.start(udp.port, udp.bindAddress);
        appLog.info(vendor, 'udp', `Receptor de syslog UDP ativo em ${udp.bindAddress}:${udp.port}`);
      } catch (err) {
        appLog.error(
          vendor,
          'udp',
          `Não foi possível iniciar o receptor UDP na porta ${udp.port}`,
          err instanceof Error ? err.message : String(err)
        );
      }
    }
    appLog.info(
      vendor,
      'boot',
      `${vendorLabel} iniciado: ${Object.keys(store.sites).length} firewall(s), janela de ${MEMORY_WINDOW.toLocaleString('pt-BR')} eventos`
    );
  }

  async function shutdown(): Promise<void> {
    for (const t of timers) clearInterval(t);
    pcapRoutes.stop();
    reportsRoutes.stop();
    intel.stop();
    await udpReceiver.stop().catch(() => undefined);
    flushUdpBuffer();
    for (const site of Object.values(store.sites)) {
      pendingPolicySiteIds.add(site.id);
      pendingAlertSiteIds.add(site.id);
    }
    await persistNow();
    await emailAlerts.persist();
    await flushPendingInserts();
  }

  return {
    vendor,
    router,
    init,
    purgeExpired: purgeExpiredAcrossAllSites,
    shutdown,
  };
}
