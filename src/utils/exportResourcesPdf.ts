import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import type { ReportBranding } from '../../shared/branding.ts';
import type { FirewallVendor, InterfaceUsage, MetricPoint } from '../types.ts';
import { l1, logoPng } from './exportExecutivePdf.ts';
import { describeInterface } from './interfaceFilter.ts';
import { fillTimeline } from './metricTimeline.ts';
import { axisTicks, fmtBytes, fmtMbps, formatTick } from './resourceFormat.ts';
import { VENDOR_THEMES } from './vendorTheme.ts';

export interface ResourcesReport {
  vendor: FirewallVendor;
  siteName: string;
  model: string;
  hours: number;
  toMs: number;
  samples: MetricPoint[];
  bucketSeconds: number;
  usageBucketSeconds: number;
  /** Interfaces escolhidas na tela; vazio = todas. */
  filter: string[];
  interfaces: Array<InterfaceUsage & { zone: string; ip: string }>;
  /** Interfaces desenhadas no gráfico comparativo. */
  charted: string[];
  idle: string[];
  /** Entrada e saída de cada interface escolhida. */
  details: Array<{ name: string; samples: MetricPoint[]; bucketSeconds: number }>;
  snmpMissing: boolean;
}

type Rgb = [number, number, number];
type Line = { label: string; color: Rgb; points: Array<[number, number | null]> };

const INK: Rgb = [15, 23, 42];
const MUTED: Rgb = [90, 101, 119];
const RULE: Rgb = [221, 226, 233];
const COLORS: Rgb[] = [[37, 99, 235], [234, 88, 12], [13, 148, 136], [147, 51, 234], [225, 29, 72], [101, 125, 18], [14, 165, 233], [146, 64, 14]];
const IN: Rgb = [13, 148, 136];
const OUT: Rgb = [124, 58, 237];

const fmtInt = (v: number) => Math.round(v).toLocaleString('pt-BR');
const fmtPct = (v: number) => `${v.toFixed(0)}%`;
const stamp = (ms: number) => new Date(ms).toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });
const interval = (sec: number) => (sec >= 3600 ? `${(sec / 3600).toLocaleString('pt-BR')} h` : `${Math.round(sec / 60)} min`);
const period = (hours: number) => (hours > 24 ? `${hours / 24} dias` : hours === 1 ? '1 hora' : `${hours} horas`);

/** Próximo valor redondo para o topo do eixo, para as marcas não saírem quebradas. */
export function niceMax(v: number): number {
  if (!(v > 0)) return 1;
  const base = 10 ** Math.floor(Math.log10(v));
  return ([1, 2, 4, 5, 8, 10].find((m) => m * base >= v) ?? 10) * base;
}

function summary(samples: MetricPoint[], avgKey: keyof MetricPoint, peakKey: keyof MetricPoint, fmt: (v: number) => string): [string, string, string] {
  let sum = 0;
  let count = 0;
  let peak: { v: number; ts: string } | null = null;
  for (const s of samples) {
    const a = s[avgKey];
    const p = s[peakKey];
    if (typeof a === 'number') {
      sum += a;
      count += 1;
    }
    if (typeof p === 'number' && (!peak || p > peak.v)) peak = { v: p, ts: s.ts };
  }
  return [count ? fmt(sum / count) : '-', peak ? fmt(peak.v) : '-', peak ? stamp(Date.parse(peak.ts)) : '-'];
}

export async function buildResourcesPdf(r: ResourcesReport, branding: ReportBranding | null, now = new Date()): Promise<jsPDF> {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const W = doc.internal.pageSize.getWidth();
  const M = 16;
  const inner = W - M * 2;
  const from = r.toMs - r.hours * 3_600_000;
  let y = 0;

  const text = (str: string, x: number, ty: number, size: number, color: Rgb = INK, bold = false, align: 'left' | 'right' | 'center' = 'left') => {
    doc.setFont('helvetica', bold ? 'bold' : 'normal');
    doc.setFontSize(size);
    doc.setTextColor(...color);
    doc.text(l1(str), x, ty, { align });
  };
  const paragraph = (str: string, size = 8.5) => {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(size);
    for (const line of doc.splitTextToSize(l1(str), inner) as string[]) {
      text(line, M, y, size, MUTED);
      y += size * 0.45;
    }
  };
  const room = (h: number) => {
    if (y + h > 278) {
      doc.addPage();
      y = 20;
    }
  };

  const chart = (title: string, lines: Line[], fmt: (v: number) => string, opts: { height?: number; max?: number; note?: string } = {}) => {
    const h = opts.height ?? 48;
    room(h + 26);
    text(title, M, y, 11, INK, true);
    y += 5;
    if (opts.note) {
      paragraph(opts.note, 8);
      y += 1;
    }
    let lx = M;
    for (const l of lines) {
      doc.setFontSize(8);
      const w = doc.getTextWidth(l1(l.label)) + 10;
      if (lx + w > W - M) {
        lx = M;
        y += 4.5;
      }
      doc.setFillColor(...l.color);
      doc.rect(lx, y - 1.9, 3.5, 1.6, 'F');
      text(l.label, lx + 5, y, 8, MUTED);
      lx += w;
    }
    y += 4.5;
    const x0 = M + 20;
    const cw = W - M - x0;
    const max = opts.max ?? niceMax(lines.reduce((m, l) => l.points.reduce((k, p) => Math.max(k, p[1] ?? 0), m), 0));
    const px = (t: number) => x0 + ((t - from) / (r.toMs - from)) * cw;
    const py = (v: number) => y + h - (Math.min(v, max) / max) * h;
    doc.setLineWidth(0.15);
    for (let i = 0; i <= 4; i += 1) {
      const v = (max * i) / 4;
      doc.setDrawColor(...RULE);
      doc.line(x0, py(v), W - M, py(v));
      text(fmt(v), x0 - 2, py(v) + 1, 7, MUTED, false, 'right');
    }
    for (const t of axisTicks(from, r.toMs, r.hours)) {
      const x = px(t);
      if (x > x0 + 4 && x < W - M - 4) text(formatTick(t, r.hours), x, y + h + 4.5, 7, MUTED, false, 'center');
    }
    doc.setLineWidth(0.4);
    for (const l of lines) {
      doc.setDrawColor(...l.color);
      let prev: [number, number] | null = null;
      for (const [t, v] of l.points) {
        // O primeiro intervalo pode começar um pouco antes do período pedido
        const p: [number, number] | null = v === null || t < from ? null : [px(t), py(v)];
        if (prev && p) doc.line(prev[0], prev[1], p[0], p[1]);
        prev = p;
      }
    }
    y += h + 13;
  };

  // Cabeçalho
  let titleX = M;
  const logo = branding?.logoDataUri ? await logoPng(branding.logoDataUri) : null;
  if (logo) {
    const w = Math.min(38, 16 * logo.ratio);
    const h = w / logo.ratio;
    doc.addImage(logo.data, 'PNG', M, 14 + (16 - h) / 2, w, h);
    titleX = M + w + 6;
  }
  text('Consumo de banda e recursos', titleX, 21, 17, INK, true);
  text([branding?.clientName, `Últimos ${period(r.hours)}`.replace('Últimos 1 hora', 'Última hora').replace(/Últimos (\d+ horas)/, 'Últimas $1')].filter(Boolean).join('  |  '), titleX, 27.5, 9.5, MUTED);
  doc.setDrawColor(...RULE);
  doc.line(M, 34, W - M, 34);
  y = 41;
  paragraph(`${VENDOR_THEMES[r.vendor].label} ${r.model}, ${r.siteName}. Período: ${stamp(from)} a ${stamp(r.toMs)}. Gerado em ${stamp(now.getTime())}.`);
  paragraph(r.filter.length > 0 ? `Interfaces neste relatório: ${r.filter.join(', ')}.` : 'Interfaces neste relatório: todas.');
  const first = r.samples[0] ? Date.parse(r.samples[0].ts) : null;
  if (first !== null && first - from > Math.max(r.hours * 360_000, 900_000)) {
    paragraph(`O histórico gravado começa em ${stamp(first)}; o que veio antes não entra nas contas.`);
  }

  const table = (head: string[], body: string[][], opts: { foot?: string[]; left?: number; widths?: Record<number, number> } = {}) => {
    const left = opts.left ?? 1;
    autoTable(doc, {
      startY: y,
      margin: { left: M, right: M, top: 20, bottom: 20 },
      head: [head.map(l1)],
      body: body.map((row) => row.map(l1)),
      ...(opts.foot ? { foot: [opts.foot.map(l1)], showFoot: 'lastPage' as const } : {}),
      theme: 'plain',
      rowPageBreak: 'avoid',
      styles: { fontSize: 8.5, cellPadding: { top: 2, bottom: 2, left: 1.5, right: 1.5 }, textColor: INK, lineColor: RULE, lineWidth: { bottom: 0.2 } },
      headStyles: { fontSize: 8, textColor: MUTED, fontStyle: 'normal' },
      footStyles: { fontStyle: 'bold' },
      columnStyles: Object.fromEntries(Object.entries(opts.widths ?? {}).map(([k, v]) => [k, { cellWidth: v }])),
      didParseCell: (d) => {
        if (d.column.index >= left) d.cell.styles.halign = 'right';
      },
    });
    y = ((doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable?.finalY ?? y) + 10;
  };

  // Consumo por interface
  y += 6;
  text('Consumo por interface', M, y, 12, INK, true);
  y += 3;
  if (r.interfaces.length === 0) {
    y += 3;
    paragraph('Não há leitura de tráfego destas interfaces no período.');
    y += 5;
  } else {
    const sum = (k: 'rxAvgMbps' | 'txAvgMbps' | 'rxBytes' | 'txBytes') => r.interfaces.reduce((s, u) => s + u[k], 0);
    table(
      ['Interface e IP', 'Zona', 'Entrada média', 'Saída média', 'Entrada pico', 'Saída pico', 'Volume entrada', 'Volume saída'],
      r.interfaces.map((u) => [u.ip ? `${u.name}\n${u.ip}` : u.name, u.zone, fmtMbps(u.rxAvgMbps), fmtMbps(u.txAvgMbps), fmtMbps(u.rxPeakMbps), fmtMbps(u.txPeakMbps), fmtBytes(u.rxBytes), fmtBytes(u.txBytes)]),
      {
        left: 2,
        // Só com filtro: somar todas contaria o mesmo tráfego na entrada de uma interface e na saída de outra
        ...(r.filter.length > 1 && r.interfaces.length > 1
          ? { foot: ['Total', '', fmtMbps(sum('rxAvgMbps')), fmtMbps(sum('txAvgMbps')), '-', '-', fmtBytes(sum('rxBytes')), fmtBytes(sum('txBytes'))] }
          : {}),
      }
    );
  }
  if (r.idle.length > 0) {
    y -= 4;
    room(12);
    paragraph(`Sem tráfego no período: ${r.idle.join(', ')}.`, 8);
    y += 7;
  }

  const byName = new Map(r.interfaces.map((u) => [u.name, u]));
  const compared = r.charted.flatMap((name) => byName.get(name) ?? []);
  // Com uma só interface, o gráfico de entrada e saída dela já basta
  if (compared.length > 0 && r.details.length !== 1) {
    const gapMs = r.usageBucketSeconds * 2500;
    chart(
      r.filter.length > 0 ? 'Banda das interfaces escolhidas' : 'Interfaces com maior consumo',
      compared.map((u, i) => ({
        label: u.ip ? `${u.name} (${u.ip})` : u.name,
        color: COLORS[i % COLORS.length],
        points: u.points.flatMap(([t, v], n): Array<[number, number | null]> => (n > 0 && t - u.points[n - 1][0] > gapMs ? [[t - 1, null], [t, v]] : [[t, v]])),
      })),
      fmtMbps,
      { note: `Entrada e saída somadas, média a cada ${interval(r.usageBucketSeconds)}.${r.interfaces.length > compared.length ? ` Mostra as ${compared.length} de maior consumo.` : ''}` }
    );
  }

  // Detalhe de cada interface escolhida
  for (const d of r.details) {
    const rows = fillTimeline(d.samples, d.bucketSeconds);
    const info = byName.get(d.name);
    const rx = summary(d.samples, 'rxMbps', 'rxPeakMbps', fmtMbps);
    const tx = summary(d.samples, 'txMbps', 'txPeakMbps', fmtMbps);
    chart(
      describeInterface(d.name, info?.zone, info?.ip),
      [
        { label: 'Entrada', color: IN, points: rows.map((p) => [p.t, p.rx]) },
        { label: 'Saída', color: OUT, points: rows.map((p) => [p.t, p.tx]) },
      ],
      fmtMbps,
      { height: 38, note: `Maior entrada: ${rx[1]}, em ${rx[2]}. Maior saída: ${tx[1]}, em ${tx[2]}.` }
    );
  }

  // Firewall inteiro
  room(60);
  text('Recursos do firewall', M, y, 12, INK, true);
  y += 5;
  paragraph('Valores do equipamento inteiro, não só das interfaces escolhidas.', 8);
  const row = (label: string, a: keyof MetricPoint, p: keyof MetricPoint, f: (v: number) => string) => [label, ...summary(r.samples, a, p, f)];
  table(
    ['', 'Média', 'Pico', 'Quando foi o pico'],
    [
      row('CPU', 'cpuPercent', 'cpuPeakPercent', fmtPct),
      row('Memória', 'memoryPercent', 'memoryPeakPercent', fmtPct),
      row('Conexões ativas', 'activeConnections', 'connectionsPeak', fmtInt),
      row('Internet (WAN), entrada', 'rxMbps', 'rxPeakMbps', fmtMbps),
      row('Internet (WAN), saída', 'txMbps', 'txPeakMbps', fmtMbps),
    ]
  );
  const timeline = fillTimeline(r.samples, r.bucketSeconds);
  const has = (k: 'cpu' | 'mem' | 'conn') => timeline.some((p) => p[k] !== null);
  if (has('cpu') || has('mem')) {
    chart(
      'CPU e memória',
      [
        { label: 'CPU', color: COLORS[1], points: timeline.map((p) => [p.t, p.cpu]) },
        { label: 'Memória', color: COLORS[0], points: timeline.map((p) => [p.t, p.mem]) },
      ],
      fmtPct,
      { height: 38, max: 100 }
    );
  } else {
    y -= 4;
    paragraph(r.snmpMissing ? 'CPU, memória e conexões não aparecem porque a leitura por SNMP ainda não está ativa neste firewall.' : 'Não há leitura de CPU e memória no período.', 8.5);
    y += 6;
  }
  if (has('conn')) chart('Conexões ativas', [{ label: 'Conexões', color: COLORS[0], points: timeline.map((p) => [p.t, p.conn]) }], fmtInt, { height: 38 });

  room(16);
  paragraph(
    `Como ler: os gráficos mostram a média de cada intervalo (${interval(r.bucketSeconds)} nos gráficos de entrada e saída, CPU, memória e conexões). O pico é a maior leitura isolada, por isso pode ficar acima da linha; o horário dele é o do intervalo em que ocorreu. O volume é estimado pela média de banda dos intervalos com leitura.`,
    8
  );

  const pages = doc.getNumberOfPages();
  for (let i = 1; i <= pages; i += 1) {
    doc.setPage(i);
    text(branding?.preparedBy ? `Preparado por ${branding.preparedBy}` : 'NetAnalyzer', M, 287, 8, MUTED);
    text(`${i}/${pages}`, W - M, 287, 8, MUTED, false, 'right');
  }
  return doc;
}

export async function exportResourcesPdf(report: ResourcesReport, branding: ReportBranding | null, filename: string): Promise<void> {
  (await buildResourcesPdf(report, branding)).save(filename);
}
