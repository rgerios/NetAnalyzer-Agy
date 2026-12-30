import type { ReportBranding } from '../shared/branding.ts';
import type { AwsSourceConfig } from '../shared/aws.ts';
import type {
  AiProviderType,
  AlertRecord,
  AlertSeverity,
  AlertSettings,
  ApplianceMetadata,
  ConfigChangeEntry,
  EmailSecurity,
  EmailTopic,
  FirewallRule,
  FirewallVendor,
  MetricSample,
  NatPolicy,
  SyslogEvent,
  TelemetrySnapshot,
} from '../shared/types.ts';

export * from '../shared/types.ts';

export interface FirewallConnectionStored {
  host: string;
  port: number;
  protocol: 'https' | 'http';
  username: string;
  passwordEncrypted?: string;
  authMode?: 'basic' | 'token';
  vdom?: string;
  ignoreTlsErrors: boolean;
  /** Ambiente AWS: fontes de log em S3 e credenciais (o secret fica criptografado). */
  aws?: AwsSiteConfigStored;
  snmp?: SnmpConfigStored;
}

export interface SnmpConfigStored {
  enabled: boolean;
  version: '2c' | '3';
  port: number;
  user: string;
  level: 'authNoPriv' | 'authPriv';
  authProtocol: 'sha' | 'sha256' | 'md5';
  privProtocol: 'aes' | 'des';
  communityEncrypted?: string;
  authKeyEncrypted?: string;
  privKeyEncrypted?: string;
}

export interface AwsSiteConfigStored {
  region: string;
  accessKeyId: string;
  secretEncrypted?: string;
  roleArn: string;
  externalId: string;
  pollSeconds: number;
  sources: AwsSourceConfig[];
}

export interface AiProviderSettings {
  provider: AiProviderType;
  model: string;
  baseUrl: string;
  apiKey: string;
  /** Mascara IPs, MACs e e-mails antes de enviar à IA (padrão: ligado). */
  anonymize?: boolean;
}

export interface FirewallSiteRecord {
  id: string;
  vendor: FirewallVendor;
  name: string;
  location: string;
  notes: string;
  connection: FirewallConnectionStored;
  appliance: ApplianceMetadata;
  retentionDays: number;
  lastPurgeAt: string | null;
  lastPurgedCount: number;
  syslogs: SyslogEvent[];
  rules: FirewallRule[];
  nats: NatPolicy[];
  telemetry: TelemetrySnapshot;
  alertSettings: AlertSettings;
  /** Estado persistente dos alertas (abertos, reconhecidos e histórico). */
  alertRecords: AlertRecord[];
  autoSyncMinutes: number;
  lastSyncAttemptAt: string | null;
  lastSyncError: string | null;
  consecutiveSyncFailures: number;
  configChanges: ConfigChangeEntry[];
  /** Início da janela em que os contadores de uso por syslog vêm sendo acumulados. */
  hitsObservedSince: string | null;
  /** Identidade do cliente nos relatórios (nome, logo, quem preparou). */
  branding?: ReportBranding;
  /** Amostras de telemetria (modo JSON local; com PostgreSQL ficam na tabela metrics). */
  metrics?: MetricSample[];
  createdAt: string;
  updatedAt: string;
}

export interface EmailSettings {
  enabled: boolean;
  host: string;
  port: number;
  security: EmailSecurity;
  username: string;
  passwordEncrypted: string;
  from: string;
  to: string[];
  ignoreTlsErrors: boolean;
  topics: EmailTopic[];
  delayMinutes: number;
}

export interface NotificationSettings {
  enabled: boolean;
  minSeverity: AlertSeverity;
  notifyOnResolve: boolean;
  webhookUrlEncrypted: string;
  telegramBotTokenEncrypted: string;
  telegramChatId: string;
  email: EmailSettings;
}

export interface UdpListenerConfig {
  enabled: boolean;
  port: number;
  bindAddress: string;
}

export interface DataStore {
  vendor: FirewallVendor;
  activeSiteId: string;
  sites: Record<string, FirewallSiteRecord>;
  aiSettings?: AiProviderSettings;
  notificationSettings?: NotificationSettings;
  udpListener?: UdpListenerConfig;
}
