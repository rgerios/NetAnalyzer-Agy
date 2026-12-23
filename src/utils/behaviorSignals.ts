import type { BehaviorFlow, BehaviorReport, FirewallVendor } from '../types.ts';

/*
 * Exposição do tráfego externo. A nota única (0 a 100, maior = melhor) é a postura de segurança
 * (posture.ts); aqui sai só um nível em palavras, para as duas não competirem.
 */
export interface RiskFactor {
  label: string;
  points: number;
  max: number;
}

export function trafficExposure(report: BehaviorReport | null): { level: string; color: string; factors: RiskFactor[] } {
  if (!report || report.totals.connections === 0) return { level: 'Sem dados', color: '#64748b', factors: [] };
  const t = report.totals;
  const threatPts = t.threatConnections > 0 ? Math.min(55, 12 + Math.log10(1 + t.threatConnections) * 14 + (t.threatConnections / t.connections) * 60) : 0;
  const blockedPts = Math.min(20, (t.blocked / t.connections) * 40);
  const threatCountries = report.countries.filter((c) => c.threatIps > 0 && c.code !== report.origin.country).length;
  const spreadPts = Math.min(15, threatCountries * 5);
  const unknownPts = Math.min(10, (t.unknownConnections / t.connections) * 40);
  const factors: RiskFactor[] = [
    { label: 'Contato com IPs em listas de ameaça', points: Math.round(threatPts), max: 55 },
    { label: 'Proporção de conexões bloqueadas', points: Math.round(blockedPts), max: 20 },
    { label: 'Países diferentes com ameaça', points: Math.round(spreadPts), max: 15 },
    { label: 'Destinos sem país identificado', points: Math.round(unknownPts), max: 10 },
  ];
  const score = Math.min(100, Math.round(threatPts + blockedPts + spreadPts + unknownPts));
  const level = score < 25 ? 'Baixa' : score < 50 ? 'Moderada' : score < 75 ? 'Alta' : 'Crítica';
  const color = score < 25 ? '#34d399' : score < 50 ? '#fbbf24' : score < 75 ? '#fb923c' : '#f43f5e';
  return { level, color, factors };
}

/** Próximo ambiente do rodízio (nulo quando não há para onde ir). */
export function nextTvVendor(vendors: FirewallVendor[], skip: FirewallVendor[], current: FirewallVendor): FirewallVendor | null {
  const start = vendors.indexOf(current);
  for (let i = 1; i <= vendors.length; i += 1) {
    const v = vendors[(start + i) % vendors.length];
    if (v !== current && !skip.includes(v)) return v;
  }
  return null;
}

export type TvBlock = { key: string; at: string; country: string; threat: boolean };

/** Junta os bloqueios novos aos já mostrados. Os "do período" ficam de fora: o horário deles é só da animação. */
export function mergeTvBlocks(previous: TvBlock[], flows: BehaviorFlow[], limit = 60): TvBlock[] {
  const byKey = new Map(previous.map((b) => [b.key, b]));
  for (const f of flows) {
    if (!f.blocked || f.fromPeriod) continue;
    const key = `${f.at}|${f.country}`;
    byKey.set(key, { key, at: f.at, country: f.country, threat: f.threat });
  }
  return [...byKey.values()].sort((a, b) => Date.parse(b.at) - Date.parse(a.at)).slice(0, limit);
}

/** Une bloqueios seguidos do mesmo país numa linha só (o mais recente vem primeiro). */
export function groupTvBlocks(blocks: TvBlock[], limit = 12): Array<TvBlock & { count: number }> {
  const out: Array<TvBlock & { count: number }> = [];
  for (const b of blocks) {
    const last = out[out.length - 1];
    if (last && last.country === b.country) {
      last.count += 1;
      last.threat = last.threat || b.threat;
    } else {
      if (out.length >= limit) break;
      out.push({ ...b, count: 1 });
    }
  }
  return out;
}
