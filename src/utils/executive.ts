import type { ActiveSection, AlertCategory, AuditOverview, BehaviorReport, FirewallVendor } from '../types.ts';
import { computePosture, SEVERITY_ORDER, type FindingSeverity, type PostureResult } from './posture.ts';

/*
 * Resumo executivo: junta os ambientes numa leitura para gestor. Só reorganiza o que a API já entrega;
 * a nota continua sendo a de posture.ts, para não existir um segundo número.
 */

export interface ExecutiveEnv {
  vendor: FirewallVendor;
  siteName: string;
  siteCount: number;
  /** Dados de demonstração: fora do resumo por padrão e sempre identificados quando incluídos. */
  sample: boolean;
  hasData: boolean;
  /** Firewall sem regras lidas: a nota considera só os alertas. */
  partial: boolean;
  posture: PostureResult;
  overview: AuditOverview;
  behavior: BehaviorReport | null;
}

export interface ExecutiveAction {
  key: string;
  /** Ambiente aberto em "Detalhes": o que tem mais ocorrências. */
  vendor: FirewallVendor;
  vendors: FirewallVendor[];
  severity: FindingSeverity;
  title: string;
  why: string;
  recommendation: string;
  section: ActiveSection;
  count: number;
}

export function toExecutiveEnv(vendor: FirewallVendor, overview: AuditOverview, behavior: BehaviorReport | null): ExecutiveEnv {
  const posture = computePosture(overview);
  return {
    vendor,
    siteName: overview.activeSite?.name ?? '',
    siteCount: overview.sites?.length ?? 1,
    sample: overview.appliance?.dataSource === 'sample',
    hasData: posture.grade !== 'unknown',
    partial: vendor !== 'aws' && overview.rulesSummary.total === 0,
    posture,
    overview,
    behavior,
  };
}

type Advice = { title: (n: number) => string; why: string; recommendation: string };
const many = (one: string, other: string) => (n: number) => `${n.toLocaleString('pt-BR')} ${n === 1 ? one : other}`;

/** O motor de alertas separa o ataque já barrado e a máquina interna suspeita: a mensagem ao gestor é outra. */
type AlertTopic = AlertCategory | 'ips-contained' | 'ips-internal' | 'av-format' | 'botnet-internal';
function topicOf(a: { id: string; category: AlertCategory }): AlertTopic {
  if (a.id === 'ips-contained') return 'ips-contained';
  if (a.id === 'botnet-internal') return 'botnet-internal';
  if (a.id === 'av-format-blocked') return 'av-format';
  if (a.id.startsWith('ips-internal-')) return 'ips-internal';
  return a.category;
}

const ALERT_ADVICE: Record<AlertTopic, Advice> = {
  'botnet-internal': { title: () => 'Máquinas internas procurando endereços suspeitos', why: 'Equipamentos da rede tentaram falar com endereços ligados a botnets nas últimas 24 horas.', recommendation: 'Examinar as máquinas listadas; se muitas forem ao mesmo destino, verificar antes se é um aplicativo comum.' },
  'av-format': { title: () => 'Arquivos barrados sem inspeção', why: 'O antivírus barrou arquivos cujo formato impede a análise; nenhum vírus foi identificado.', recommendation: 'Confirmar com o usuário se o download era esperado.' },
  'ips-internal': { title: many('máquina interna em atividade suspeita', 'máquinas internas em atividade suspeita'), why: 'Um equipamento da rede tentou contato com endereços ligados a ataques e pode estar infectado.', recommendation: 'Isolar e examinar a máquina antes de devolvê-la à rede.' },
  'ips-contained': { title: () => 'Ataques externos bloqueados', why: 'A proteção barrou tentativas vindas da internet no período recente.', recommendation: 'Manter o bloqueio e revisar se os serviços expostos na internet são mesmo necessários.' },
  malware: { title: many('detecção de malware', 'detecções de malware'), why: 'Um arquivo ou acesso malicioso foi identificado na rede.', recommendation: 'Verificar os computadores envolvidos e confirmar que o antivírus deles está atualizado.' },
  ips: { title: many('origem com tentativa de ataque', 'origens com tentativas de ataque'), why: 'O firewall identificou o ataque, mas nem tudo consta como bloqueado.', recommendation: 'Verificar o que passou e bloquear as origens.' },
  auth: { title: many('alerta de falhas de login', 'alertas de falhas de login'), why: 'Muitas tentativas de acesso recusadas podem indicar alguém adivinhando senhas.', recommendation: 'Restringir a administração a endereços conhecidos e exigir segundo fator.' },
  'critical-log': { title: many('falha grave registrada', 'falhas graves registradas'), why: 'O próprio equipamento classificou o evento como grave.', recommendation: 'Analisar cada evento e corrigir a causa com o responsável pela rede.' },
  anomaly: { title: many('comportamento fora do padrão', 'comportamentos fora do padrão'), why: 'O tráfego fugiu do normal, como em uma varredura de portas ou um pico repentino.', recommendation: 'Identificar a origem e bloqueá-la se não for conhecida.' },
  'suspicious-traffic': { title: many('origem insistindo em acessos bloqueados', 'origens insistindo em acessos bloqueados'), why: 'O bloqueio funcionou, mas a insistência merece verificação.', recommendation: 'Identificar as origens: se internas, corrigir a máquina; se externas, bloquear de vez.' },
  vpn: { title: many('problema de VPN', 'problemas de VPN'), why: 'Filiais ou usuários remotos podem estar sem acesso.', recommendation: 'Restabelecer o túnel e verificar a estabilidade do link.' },
  license: { title: many('licença vencida ou a vencer', 'licenças vencidas ou a vencer'), why: 'Sem licença, a proteção correspondente deixa de ser atualizada.', recommendation: 'Renovar já as vencidas e programar as demais antes do vencimento.' },
  'link-down': { title: many('link fora do ar', 'links fora do ar'), why: 'A rede pode estar sem redundância ou com uma área isolada.', recommendation: 'Acionar a operadora ou verificar o cabeamento da interface.' },
  bandwidth: { title: many('link próximo do limite', 'links próximos do limite'), why: 'Lentidão para os usuários nos horários de pico.', recommendation: 'Identificar quem mais consome e avaliar ampliar o link.' },
  'traffic-volume': { title: many('volume acima do esperado', 'volumes acima do esperado'), why: 'O volume de eventos passou do limite configurado.', recommendation: 'Confirmar se o aumento é legítimo.' },
  resource: { title: many('equipamento sobrecarregado', 'alertas de equipamento sobrecarregado'), why: 'Processador ou memória no limite podem derrubar a rede.', recommendation: 'Reduzir a carga ou avaliar a troca do equipamento.' },
  collector: { title: many('falha na coleta de dados', 'falhas na coleta de dados'), why: 'Enquanto a coleta falha, parte da rede fica sem monitoramento.', recommendation: 'Restabelecer o envio de logs e o acesso à API do equipamento.' },
  'config-change': { title: many('mudança de configuração', 'mudanças de configuração'), why: 'A configuração do equipamento mudou nas últimas 24 horas.', recommendation: 'Confirmar que a mudança foi autorizada.' },
};

const FINDING_ADVICE: Record<string, { why: string; recommendation: string }> = {
  'rules-overpermissive': { why: 'Liberam mais acesso do que o necessário e facilitam o avanço de um invasor.', recommendation: 'Restringir origem, destino e serviço ao que cada sistema realmente usa.' },
  'rules-shadowed': { why: 'Nunca são aplicadas, o que esconde erros na política.', recommendation: 'Reordenar ou remover essas regras.' },
  'rules-unused': { why: 'Acessos que ninguém usa são portas abertas sem necessidade.', recommendation: 'Desabilitar, acompanhar por um período e depois remover.' },
  'rules-disabled': { why: 'Atrapalham a leitura e a auditoria da política.', recommendation: 'Remover as que não voltarão a ser usadas.' },
  'nats-orphaned': { why: 'Apontam para itens que não existem mais.', recommendation: 'Remover esses redirecionamentos.' },
  'nats-unused': { why: 'Podem manter publicado um serviço que ninguém usa.', recommendation: 'Confirmar com o responsável e remover.' },
  'coverage-no-syslog': { why: 'Sem logs não dá para saber o que acontece na rede.', recommendation: 'Configurar o envio de logs do equipamento.' },
  'coverage-silent': { why: 'O equipamento ainda não está enviando logs.', recommendation: 'Configurar o envio de logs do equipamento.' },
};

/** Alertas do mesmo assunto viram uma ação só, mesmo em ambientes diferentes: a recomendação é a mesma. */
function alertActions(envs: ExecutiveEnv[]): ExecutiveAction[] {
  const groups = new Map<AlertTopic, { critical: boolean; byVendor: Map<FirewallVendor, number> }>();
  for (const env of envs) {
    for (const a of env.overview.alerts ?? []) {
      const topic = topicOf(a);
      const g = groups.get(topic) ?? { critical: false, byVendor: new Map<FirewallVendor, number>() };
      g.critical = g.critical || a.severity === 'critical';
      g.byVendor.set(env.vendor, (g.byVendor.get(env.vendor) ?? 0) + 1);
      groups.set(topic, g);
    }
  }
  return [...groups].flatMap(([topic, g]) => {
    const advice = ALERT_ADVICE[topic];
    if (!advice) return [];
    const vendors = [...g.byVendor].sort((a, b) => b[1] - a[1]).map(([v]) => v);
    const count = [...g.byVendor.values()].reduce((sum, c) => sum + c, 0);
    return [
      {
        key: `alert:${topic}`,
        vendor: vendors[0],
        vendors,
        severity: g.critical ? ('critical' as const) : ('medium' as const),
        title: advice.title(count),
        why: advice.why,
        recommendation: advice.recommendation,
        section: 'overview' as const,
        count,
      },
    ];
  });
}

function envActions(env: ExecutiveEnv): ExecutiveAction[] {
  const out: ExecutiveAction[] = [];
  for (const f of env.posture.findings) {
    const advice = FINDING_ADVICE[f.id];
    if (!advice) continue;
    out.push({ key: `${env.vendor}:${f.id}`, vendor: env.vendor, vendors: [env.vendor], severity: f.severity, title: f.title, ...advice, section: f.section, count: f.count ?? 1 });
  }
  if (env.partial && !(env.overview.alerts ?? []).some((a) => a.category === 'collector')) {
    out.push({
      key: `${env.vendor}:partial`,
      vendor: env.vendor,
      vendors: [env.vendor],
      severity: 'high',
      title: 'Regras do firewall não foram lidas',
      why: 'A nota considera só os alertas; a configuração ficou fora da análise.',
      recommendation: 'Restabelecer o acesso do NetAnalyzer à API do firewall.',
      section: 'connect',
      count: 1,
    });
  }
  return out;
}

export interface ExecutiveSummary {
  headline: string;
  connections: number;
  blocked: number;
  threats: number;
  /** Ambientes cujo tráfego das 24 h ainda não chegou ou falhou. */
  missingTraffic: FirewallVendor[];
  countries: Array<{ code: string; blocked: number }>;
  hourly: Array<{ hourLabel: string; total: number; blocked: number }>;
  peak: { hourLabel: string; blocked: number } | null;
  actions: ExecutiveAction[];
  totalActions: number;
}

export function buildExecutiveSummary(envs: ExecutiveEnv[], maxActions = 5): ExecutiveSummary {
  const countries = new Map<string, number>();
  const hours = new Map<string, { hourLabel: string; total: number; blocked: number }>();
  let connections = 0;
  let blocked = 0;
  let threats = 0;
  for (const env of envs) {
    if (env.behavior) {
      connections += env.behavior.totals.connections;
      blocked += env.behavior.totals.blocked;
      threats += env.behavior.totals.threatConnections;
      for (const c of env.behavior.countries) {
        // "XX" é origem sem país identificado: não entra no ranking
        if (c.blocked > 0 && c.code !== 'XX') countries.set(c.code, (countries.get(c.code) ?? 0) + c.blocked);
      }
    }
    for (const h of env.overview.hourlyLogVolume ?? []) {
      const cur = hours.get(h.hourLabel) ?? { hourLabel: h.hourLabel, total: 0, blocked: 0 };
      cur.total += h.total;
      cur.blocked += h.blocked;
      hours.set(h.hourLabel, cur);
    }
  }
  const hourly = [...hours.values()];
  const peak = hourly.reduce<(typeof hourly)[number] | null>((best, h) => (h.blocked > (best?.blocked ?? 0) ? h : best), null);
  const actions = [...alertActions(envs), ...envs.flatMap(envActions)].sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || b.count - a.count
  );

  const critical = envs.filter((e) => e.posture.grade === 'critical').length;
  const attention = envs.filter((e) => e.posture.grade === 'attention').length;
  const of = (n: number, state: string) =>
    envs.length === 1 ? `O ambiente está ${state}` : n === envs.length ? `Todos os ambientes estão ${state}` : `${n} de ${envs.length} ambientes ${n === 1 ? 'está' : 'estão'} ${state}`;
  const headline =
    envs.length === 0
      ? 'Nenhum ambiente incluído no resumo.'
      : critical > 0
        ? `${of(critical, 'em situação crítica')}.`
        : attention > 0
          ? `${of(attention, 'em atenção')}.`
          : `${of(envs.length, 'em boa situação')}.`;

  return {
    headline,
    connections,
    blocked,
    threats,
    missingTraffic: envs.filter((e) => !e.behavior).map((e) => e.vendor),
    countries: [...countries].map(([code, n]) => ({ code, blocked: n })).sort((a, b) => b.blocked - a.blocked).slice(0, 5),
    hourly,
    peak: peak ? { hourLabel: peak.hourLabel, blocked: peak.blocked } : null,
    actions: actions.slice(0, maxActions),
    totalActions: actions.length,
  };
}
