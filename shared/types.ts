export type FirewallVendor = 'sonicwall' | 'fortigate' | 'aws';

export type ActiveSection =
  | 'executive'
  | 'today'
  | 'overview'
  | 'syslogs'
  | 'destinations'
  | 'behavior'
  | 'pcap'
  | 'alb'
  | 'vpcflow'
  | 'waf'
  | 'rules'
  | 'nats'
  | 'config-history'
  | 'resources'
  | 'reports'
  | 'ai'
  | 'troubleshooting'
  | 'connect';

export type SyslogSeverity =
  | 'emergency'
  | 'alert'
  | 'critical'
  | 'error'
  | 'warning'
  | 'notice'
  | 'info'
  | 'debug';

export type SyslogAction = 'allow' | 'drop' | 'deny' | 'reset' | 'nat' | 'system';

export interface SyslogEvent {
  id: string;
  timestamp: string;
  firewallHost: string;
  serialNumber: string;
  priority: number;
  severity: SyslogSeverity;
  categoryCode: string;
  categoryName: string;
  messageId: string;
  action: SyslogAction;
  srcIp: string;
  srcPort: number | null;
  srcZone: string;
  dstIp: string;
  dstPort: number | null;
  dstZone: string;
  natSrcIp: string | null;
  natSrcPort: number | null;
  natDstIp: string | null;
  natDstPort: number | null;
  protocol: string;
  ruleRef: string | null;
  natRuleRef: string | null;
  bytesSent: number;
  bytesRcvd: number;
  /** Log parcial de uma sessão já contada: soma bytes, mas não é uma nova conexão. */
  continued?: true;
  appName: string | null;
  user: string | null;
  message: string;
  raw: string;
  source: 'upload' | 'udp' | 'paste' | 'sample' | 's3' | 'cloudwatch';
  ingestedAt: string;
  /** Detalhes extras do log de origem (ALB: método, caminho, latência, TLS, user-agent…). */
  meta?: Record<string, string | number | boolean>;
}

export type RuleHealthStatus =
  | 'active'
  | 'unused'
  | 'shadowed'
  | 'disabled'
  | 'overpermissive';

export interface FirewallRule {
  id: string;
  uuid?: string;
  name: string;
  priority: number;
  fromZone: string;
  toZone: string;
  source: string;
  destination: string;
  service: string;
  /** Restrições extras (usuário, horário, porta de origem); ausente = nenhuma. */
  conditions?: string;
  action: 'allow' | 'deny' | 'discard';
  enabled: boolean;
  applianceHits: number;
  syslogHits: number;
  lastHitAt: string | null;
  comment: string;
  status: RuleHealthStatus;
  findingReason: string;
  shadowedBy?: string;
  sourceOrigin: 'api' | 'exp' | 'json' | 'sample';
}

export type NatHealthStatus = 'active' | 'unused' | 'disabled' | 'orphaned';

export interface NatPolicy {
  id: string;
  uuid?: string;
  name: string;
  priority: number;
  inboundInterface: string;
  outboundInterface: string;
  origSource: string;
  transSource: string;
  origDestination: string;
  transDestination: string;
  origService: string;
  transService: string;
  enabled: boolean;
  applianceHits: number;
  syslogHits: number;
  lastHitAt: string | null;
  comment: string;
  status: NatHealthStatus;
  findingReason: string;
  sourceOrigin: 'api' | 'exp' | 'json' | 'sample';
  /** Falso quando o firewall não informa o contador: sem prova, o item não é dado como sem uso. */
  hitsKnown?: boolean;
  /** Se alguma política usa o objeto, quando o firewall permite saber (VIP e IP Pool do FortiGate). */
  referenced?: boolean;
}

export interface UdpUnmatchedSource {
  address: string;
  serialNumber: string;
  count: number;
  lastSeenAt: string;
}

export interface UdpListenerStatus {
  running: boolean;
  port: number;
  bindAddress: string;
  packetsReceived: number;
  lastPacketAt: string | null;
  lastError: string | null;
  /** Eventos descartados por não pertencerem a nenhum firewall cadastrado. */
  unmatchedEvents?: number;
  unmatchedSources?: UdpUnmatchedSource[];
}

export interface ApplianceMetadata {
  model: string;
  serialNumber: string;
  firmware: string;
  romVersion?: string;
  safemodeVersion?: string;
  uptimeFormatted?: string;
  uptimeSeconds?: number;
  cpuPercent?: number | null;
  memoryPercent?: number | null;
  activeConnections?: number | null;
  maxConnections?: number | null;
  haRole?: string;
  host: string;
  lastSyncAt: string | null;
  dataSource: 'none' | 'api' | 'exp' | 'json' | 'sample';
  /** Versão da leitura das políticas: quando muda, a primeira coleta não é comparada com a anterior. */
  policyFormat?: number;
}

export interface InterfaceTelemetry {
  name: string;
  zone: string;
  ip: string;
  linkStatus: 'up' | 'down';
  linkSpeedMbps: number;
  rxMbps: number;
  txMbps: number;
  rxBytes: number;
  txBytes: number;
  rxErrors: number;
  txErrors: number;
  utilizationPercent: number;
  role: 'wan-primary' | 'wan-failover' | 'internal';
  /** Desligada na configuração: link fora do ar é o esperado. */
  adminDown?: boolean;
}

export interface VpnTunnelStatus {
  name: string;
  type: 'ipsec' | 'sslvpn';
  peer: string;
  status: 'up' | 'down';
  rxBytes: number;
  txBytes: number;
  activeUsers?: number;
}

export interface SecurityServiceLicense {
  service: string;
  status: 'active' | 'expiring' | 'expired' | 'unlicensed';
  expiresAt: string | null;
}

export interface SdwanLinkHealth {
  check: string;
  iface: string;
  alive: boolean;
  latencyMs: number | null;
  jitterMs: number | null;
  lossPercent: number | null;
}

/** Saúde do equipamento além de CPU, memória e banda (hoje, FortiGate por API ou SNMP). */
export interface DeviceHealth {
  at: string;
  diskPercent: number | null;
  /** Sessões novas por segundo. */
  sessionRate: number | null;
  ha: { mode: string; members: Array<{ name: string; inSync: boolean | null }> } | null;
  sdwan: SdwanLinkHealth[];
  sensors: Array<{ name: string; value: string; alarm: boolean }>;
}

export interface TelemetrySnapshot {
  interfaces: InterfaceTelemetry[];
  vpns: VpnTunnelStatus[];
  licenses: SecurityServiceLicense[];
  health?: DeviceHealth;
}

export interface RetentionStatus {
  retentionDays: number;
  autoPurgeEnabled: boolean;
  lastPurgeAt: string | null;
  lastPurgedCount: number;
  oldestEventAt: string | null;
  newestEventAt: string | null;
  storeSizeBytes: number;
}

export interface HourlyLogVolumePoint {
  hourLabel: string;
  total: number;
  allow: number;
  blocked: number;
}

export type AlertSeverity = 'critical' | 'warning';

export type AlertCategory =
  | 'bandwidth'
  | 'link-down'
  | 'traffic-volume'
  | 'anomaly'
  | 'ips'
  | 'malware'
  | 'critical-log'
  | 'suspicious-traffic'
  | 'vpn'
  | 'license'
  | 'resource'
  | 'collector'
  | 'config-change'
  | 'auth';

export interface AlertSettings {
  bandwidthUtilizationLimitPercent: number;
  bandwidthMbpsLimit: number;
  hourlyLogVolumeLimit: number;
  syslogTrafficMbLimit: number;
  blockedTrafficRatioLimitPercent: number;
  anomalyDetectionEnabled: boolean;
  anomalySpikeMultiplier: number;
  portScanUniquePortsThreshold: number;
  alertOnIps: boolean;
  alertOnCriticalLogs: boolean;
  suspiciousBlockThreshold: number;
  /** Janela deslizante (minutos) usada para avaliar os alertas baseados em syslog. */
  alertWindowMinutes: number;
  cpuLimitPercent: number;
  memoryLimitPercent: number;
  /** Minutos sem receber syslog antes de alertar (0 desativa). */
  silenceMinutes: number;
  alertOnVpnDown: boolean;
  alertOnLicense: boolean;
  alertOnConfigChange: boolean;
  adminLoginFailureThreshold: number;
}

export interface OverviewAlert {
  id: string;
  severity: AlertSeverity;
  category: AlertCategory;
  title: string;
  description: string;
  metricValue: string;
  sourceIp?: string;
  interfaceName?: string;
  eventCount?: number;
  lastSeenAt?: string;
  syslogFilterQuery?: string;
  aiPrompt?: string;
  /** Preenchidos pelo motor de alertas persistente. */
  key?: string;
  status?: AlertStatus;
  firstSeenAt?: string;
  acknowledgedBy?: string | null;
  acknowledgedAt?: string | null;
}

export type AlertStatus = 'open' | 'acknowledged' | 'resolved';

export interface AlertRecord extends OverviewAlert {
  key: string;
  status: AlertStatus;
  firstSeenAt: string;
  lastDetectedAt: string;
  resolvedAt: string | null;
  acknowledgedBy: string | null;
  acknowledgedAt: string | null;
  notifiedAt: string | null;
}

export interface NotificationPublicConfig {
  enabled: boolean;
  minSeverity: AlertSeverity;
  notifyOnResolve: boolean;
  hasWebhook: boolean;
  hasTelegram: boolean;
  telegramChatId: string;
  email: EmailPublicConfig;
}

export const EMAIL_TOPICS = ['link', 'vpn', 'collector', 'port', 'resource', 'license', 'config', 'security'] as const;
/** O que pode ir por e-mail; cada alerta pertence a um tipo só. */
export type EmailTopic = (typeof EMAIL_TOPICS)[number];
export type EmailSecurity = 'starttls' | 'ssl' | 'none';

export interface EmailQueueStatus {
  queued: number;
  lastSentAt: string | null;
  lastError: string | null;
}

export interface EmailPublicConfig {
  enabled: boolean;
  configured: boolean;
  host: string;
  port: number;
  security: EmailSecurity;
  username: string;
  hasPassword: boolean;
  from: string;
  to: string[];
  ignoreTlsErrors: boolean;
  topics: EmailTopic[];
  /** Minutos de confirmação antes de avisar que caiu ou que voltou. */
  delayMinutes: number;
  status: EmailQueueStatus;
}

export interface MetricSample {
  ts: string;
  cpuPercent: number | null;
  memoryPercent: number | null;
  activeConnections: number | null;
  /** Nulo quando não havia leitura anterior para calcular a taxa. */
  wanRxMbps: number | null;
  wanTxMbps: number | null;
  /** Mbps [entrada, saída] por interface com tráfego. */
  ifaces?: Record<string, [number, number]>;
}

/** Ponto do gráfico de histórico: média (e pico de banda) de um intervalo. */
export interface MetricPoint {
  ts: string;
  cpuPercent: number | null;
  memoryPercent: number | null;
  activeConnections: number | null;
  rxMbps: number | null;
  txMbps: number | null;
  rxPeakMbps: number | null;
  txPeakMbps: number | null;
  cpuPeakPercent: number | null;
  memoryPeakPercent: number | null;
  connectionsPeak: number | null;
}

/** Consumo de uma interface num período. */
export interface InterfaceUsage {
  name: string;
  rxAvgMbps: number;
  txAvgMbps: number;
  rxPeakMbps: number;
  txPeakMbps: number;
  /** Volume estimado pela média de cada intervalo medido. */
  rxBytes: number;
  txBytes: number;
  /** [instante em ms, entrada + saída em Mbps], em ordem de tempo. */
  points: Array<[number, number]>;
}

export interface SnmpConfigPublic {
  enabled: boolean;
  version: '2c' | '3';
  port: number;
  user: string;
  level: 'authNoPriv' | 'authPriv';
  authProtocol: 'sha' | 'sha256' | 'md5';
  privProtocol: 'aes' | 'des';
  hasCommunity: boolean;
  hasAuthKey: boolean;
  hasPrivKey: boolean;
}

/** Situação da leitura contínua (SNMP a cada 15 s ou, sem ele, API a cada minuto). */
export interface LiveTelemetryStatus {
  source: 'snmp' | 'api' | null;
  at: string | null;
  cpuPercent: number | null;
  memoryPercent: number | null;
  activeConnections: number | null;
  rxMbps: number | null;
  txMbps: number | null;
  snmpEnabled: boolean;
  snmpError: string | null;
}

export type ConfigSectionStatus = 'ok' | 'unavailable' | 'error';

export interface ConfigSectionSummary {
  key: string;
  label: string;
  status: ConfigSectionStatus;
  count: number;
  /** Identifica o conteúdo gravado; igual ao do dia anterior quando nada mudou. */
  hash?: string;
  /** Quais partes da categoria responderam (ex.: "1101"); só se compara com a mesma cobertura. */
  parts?: string;
}

export interface ConfigChangeTotals {
  added: number;
  removed: number;
  modified: number;
}

/** Mudanças em relação ao snapshot anterior, por categoria. */
export interface ConfigSnapshotChanges {
  sections: Record<string, ConfigChangeTotals & { reordered?: boolean }>;
  /** Regras que passaram a liberar qualquer origem, destino e serviço. */
  opened: string[];
}

export interface ConfigSnapshotInfo {
  id: number;
  day: string;
  takenAt: string;
  trigger: 'auto' | 'manual';
  sections: ConfigSectionSummary[];
  /** null = primeiro snapshot, não há com o que comparar. */
  changes: ConfigSnapshotChanges | null;
}

export interface ConfigItemDiff {
  kind: 'added' | 'removed' | 'modified';
  name: string;
  opened?: boolean;
  fields: Array<{ path: string; before: string | null; after: string | null }>;
}

export interface ConfigSectionDiff {
  key: string;
  label: string;
  /** Preenchido quando a categoria não foi lida em um dos dois dias. */
  notCompared?: string;
  reordered?: boolean;
  totals: ConfigChangeTotals;
  items: ConfigItemDiff[];
}

export interface ConfigChangeEntry {
  at: string;
  rulesAdded: number;
  rulesRemoved: number;
  rulesModified: number;
  natsAdded: number;
  natsRemoved: number;
  natsModified: number;
  details: string[];
}

export interface SyncStatus {
  autoSyncMinutes: number;
  lastAttemptAt: string | null;
  lastError: string | null;
  consecutiveFailures: number;
}

export interface FirewallConnectionPublic {
  host: string;
  port: number;
  protocol: 'https' | 'http';
  username: string;
  hasSavedPassword: boolean;
  authMode?: 'basic' | 'token';
  vdom?: string;
  ignoreTlsErrors: boolean;
  snmp?: SnmpConfigPublic;
}

export interface FirewallSiteSummary {
  id: string;
  vendor: FirewallVendor;
  name: string;
  location: string;
  notes: string;
  appliance: ApplianceMetadata;
  connection: FirewallConnectionPublic;
  totalSyslogs: number;
  rulesCount: number;
  natsCount: number;
  alertsCount: number;
  criticalAlertsCount: number;
  sync?: SyncStatus;
  createdAt: string;
  updatedAt: string;
}

export interface AuthStatus {
  authenticated: boolean;
  needsSetup: boolean;
  username: string | null;
  /** "viewer" só lê: não cria, edita nem apaga nada, e só vê os vendors em `vendors`. */
  role: 'admin' | 'viewer' | null;
  /** Para "admin", lista sempre os três (sem restrição real). Para "viewer", o que foi liberado. */
  vendors: FirewallVendor[];
}

/** Um usuário cadastrado, como o painel de Usuários (admin) lista e edita. */
export interface UserAccount {
  username: string;
  role: 'admin' | 'viewer';
  vendors: FirewallVendor[];
  createdAt: string;
}

export interface AuditOverview {
  vendor: FirewallVendor;
  activeSite: {
    id: string;
    vendor: FirewallVendor;
    name: string;
    location: string;
    notes: string;
    connection: FirewallConnectionPublic;
  };
  sites: FirewallSiteSummary[];
  appliance: ApplianceMetadata;
  totalSyslogs: number;
  syslogBreakdown: {
    allow: number;
    blocked: number;
    system: number;
    criticalAndError: number;
    warning: number;
    infoAndNotice: number;
  };
  rulesSummary: {
    total: number;
    active: number;
    unused: number;
    shadowed: number;
    disabled: number;
    overpermissive: number;
  };
  natsSummary: {
    total: number;
    active: number;
    unused: number;
    disabled: number;
    orphaned: number;
  };
  topBlockedSources: Array<{ ip: string; count: number; zone: string }>;
  topTargetedPorts: Array<{ port: string; protocol: string; count: number; blocked: number }>;
  zoneTraffic: Array<{ pair: string; allow: number; blocked: number }>;
  hourlyLogVolume: HourlyLogVolumePoint[];
  telemetry: TelemetrySnapshot;
  alertSettings: AlertSettings;
  alerts: OverviewAlert[];
  udpStatus: UdpListenerStatus;
  retention: RetentionStatus;
  /** Quantidade de eventos recentes mantidos em memória para as análises da tela. */
  analysisWindowSize?: number;
  sync?: SyncStatus;
  configChanges?: ConfigChangeEntry[];
  hitsObservedSince?: string | null;
}

export interface AuditReportData {
  generatedAt: string;
  overview: AuditOverview;
  recommendations: Array<{
    severity: 'high' | 'medium' | 'low';
    title: string;
    detail: string;
    affectedCount: number;
  }>;
  criticalEvents: SyslogEvent[];
  rules: FirewallRule[];
  nats: NatPolicy[];
  cliDisableScript: string;
}

export type AiProviderType = 'gemini' | 'openrouter' | 'openai' | 'local';

export interface AiPublicConfig {
  provider: AiProviderType;
  model: string;
  baseUrl: string;
  hasCustomKey: boolean;
  hasServerGeminiKey: boolean;
  maskedKey: string;
  anonymize: boolean;
}

export interface AiChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  provider?: AiProviderType;
  model?: string;
}

export interface IpConsumptionTimelinePoint {
  bucketLabel: string;
  bytesSent: number;
  bytesRcvd: number;
  mbps: number;
  events: number;
}

export interface IpConsumptionDestination {
  ip: string;
  port: number | null;
  protocol: string;
  totalBytes: number;
  bytesSent: number;
  bytesRcvd: number;
  events: number;
}

export interface IpConsumptionConsumer {
  ip: string;
  totalBytes: number;
  bytesSent: number;
  bytesRcvd: number;
  avgMbps: number;
  events: number;
}

export interface IpConsumptionReport {
  ip: string;
  windowMinutes: number;
  totalBytes: number;
  bytesSent: number;
  bytesRcvd: number;
  avgMbps: number;
  sentMbps: number;
  rcvdMbps: number;
  eventCount: number;
  allowCount: number;
  blockedCount: number;
  lastSeenAt: string | null;
  timeline: IpConsumptionTimelinePoint[];
  topDestinations: IpConsumptionDestination[];
  topServices: Array<{ service: string; totalBytes: number; events: number }>;
  topConsumers: IpConsumptionConsumer[];
}

export type AppLogLevel = 'info' | 'warn' | 'error';

export interface AppLogEntry {
  id: string;
  ts: string;
  level: AppLogLevel;
  vendor: FirewallVendor | 'system';
  scope: string;
  message: string;
  detail?: string;
}

export type {
  DestinationMetric,
  DestinationNode,
  DestinationScope,
  DestinationService,
  DestinationsReport,
} from './destinations.ts';

export type { SourceNode, SourcesReport } from './sources.ts';

export type {
  BehaviorCountry,
  BehaviorFlow,
  BehaviorHourly,
  BehaviorIp,
  BehaviorOrigin,
  BehaviorIntelStatus,
  BehaviorReport,
  BehaviorThreatCategory,
} from './behavior.ts';
export type { PortStat, PortsReport } from './ports.ts';
export type {
  PcapConversation,
  PcapEndpoint,
  PcapFileInfo,
  PcapFinding,
  PcapLayer,
  PcapPacketDetail,
  PcapPacketRow,
  PcapPacketsPage,
  PcapSessionInfo,
  PcapStreamView,
  PcapSummary,
  PcapUploadResult,
} from './pcap.ts';

export type {
  AccessCategoryRow,
  AccessCountryRow,
  AccessDestinationRow,
  AccessReportData,
  AccessServiceRow,
  AccessSourceRow,
  ReportFileInfo,
  ReportScheduleConfig,
  ReportScheduleState,
  AccessTimelinePoint,
} from './accessReport.ts';
