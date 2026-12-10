import type { PortStat } from './ports.ts';

export type BehaviorThreatCategory = 'blacklist' | 'botnet' | 'tor';

export interface BehaviorCountry {
  code: string;
  connections: number;
  blocked: number;
  bytes: number;
  ips: number;
  threatIps: number;
}

export interface BehaviorIp {
  ip: string;
  country: string | null;
  asn: number | null;
  asnOrg: string | null;
  connections: number;
  blocked: number;
  bytes: number;
  threats: string[];
  categories: BehaviorThreatCategory[];
  topSources: Array<{ ip: string; count: number }>;
  lastSeen: string | null;
}

/** Conexão recente (para a animação em tempo real). */
export interface BehaviorFlow {
  at: string;
  country: string;
  blocked: boolean;
  threat: boolean;
  /** Bloqueio do período (não do último lote), acrescentado para o mapa sempre mostrar os bloqueios. */
  fromPeriod?: boolean;
}

export interface BehaviorIntelSource {
  id: string;
  label: string;
  kind: 'geo' | 'asn' | 'list';
  category?: BehaviorThreatCategory;
  updatedAt: string | null;
  entries: number;
  error: string | null;
}

export interface BehaviorIntelStatus {
  updating: boolean;
  lastCheckAt: string | null;
  autoUpdate: boolean;
  ready: boolean;
  sources: BehaviorIntelSource[];
}

/** País do firewall, descoberto automaticamente (IP público da WAN ou IP traduzido nos logs). */
export interface BehaviorOrigin {
  country: string;
  ip: string | null;
  source: 'wan' | 'nat' | 'fallback' | 'region';
}

export interface BehaviorReport {
  generatedAt: string;
  minutes: number;
  origin: BehaviorOrigin;
  analyzedEvents: number;
  publicIps: number;
  totals: { connections: number; blocked: number; countries: number; threatConnections: number; unknownConnections: number };
  countries: BehaviorCountry[];
  ips: BehaviorIp[];
  threats: BehaviorIp[];
  /** Conexões reais novas desde `since` (ou do último minuto), em ordem de tempo; amostradas se forem muitas. */
  flows: BehaviorFlow[];
  flowsTotal: number;
  /** Sem conexões novas (AWS entrega em lotes): o mapa reproduz eventos recentes. */
  flowsReplay?: boolean;
  flowsSampleEvery: number;
  /** Totais reais entre os eventos recentes (a amostra do mapa privilegia bloqueios e ameaças). */
  flowsBlockedTotal?: number;
  flowsThreatTotal?: number;
  intel: BehaviorIntelStatus;
  dataSource: 'memory' | 'database';
  truncated: boolean;
  /** Filtro por porta de destino aplicado e ranking das portas dos destinos públicos. */
  dstPort?: string;
  ports?: PortStat[];
}

/** Atividade por hora do dia (0-23) no fuso do navegador, para o relógio do Behavior. */
export interface BehaviorHourly {
  hours: Array<{ hour: number; total: number; blocked: number }>;
  minutes: number;
  dataSource: 'memory' | 'database';
}
