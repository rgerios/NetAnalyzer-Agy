import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import type { ReportBranding } from '../../shared/branding.ts';
import { countryName } from './countryNames.ts';
import type { ExecutiveEnv, ExecutiveSummary } from './executive.ts';
import { GRADE_LABEL, SEVERITY_LABEL, type FindingSeverity, type PostureGrade } from './posture.ts';
import { VENDOR_THEMES } from './vendorTheme.ts';

type Rgb = [number, number, number];
const INK: Rgb = [15, 23, 42];
const MUTED: Rgb = [90, 101, 119];
const LINE: Rgb = [221, 226, 233];
const SOFT: Rgb = [246, 248, 250];
const GRADE_RGB: Record<PostureGrade, Rgb> = { good: [21, 128, 61], attention: [180, 83, 9], critical: [185, 28, 28], unknown: [100, 116, 139] };
const SEVERITY_RGB: Record<FindingSeverity, Rgb> = { critical: [185, 28, 28], high: [194, 65, 12], medium: [180, 83, 9], low: [100, 116, 139] };

/** A fonte padrão do PDF cobre os acentos do português (Latin-1); o que passar disso vira "?". */
export const l1 = (s: string) => s.replace(/[–—]/g, '-').replace(/[“”]/g, '"').replace(/[^\n\x20-\xFF]/g, '?');
const n = (v: number) => v.toLocaleString('pt-BR');

/** Converte o logo (PNG, JPEG ou WebP) em PNG, que o PDF aceita. */
export async function logoPng(dataUri: string): Promise<{ data: string; ratio: number } | null> {
  try {
    const img = new Image();
    img.src = dataUri;
    await img.decode();
    const scale = Math.min(1, 800 / Math.max(img.naturalWidth, img.naturalHeight));
    const canvas = document.createElement('canvas');
    canvas.width = Math.max(1, Math.round(img.naturalWidth * scale));
    canvas.height = Math.max(1, Math.round(img.naturalHeight * scale));
    canvas.getContext('2d')?.drawImage(img, 0, 0, canvas.width, canvas.height);
    return { data: canvas.toDataURL('image/png'), ratio: canvas.width / canvas.height };
  } catch {
    return null;
  }
}

export async function buildExecutivePdf(envs: ExecutiveEnv[], s: ExecutiveSummary, branding: ReportBranding | null, now = new Date()): Promise<jsPDF> {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const W = doc.internal.pageSize.getWidth();
  const M = 16;
  const inner = W - M * 2;
  const text = (str: string, x: number, y: number, size: number, color: Rgb = INK, bold = false, align: 'left' | 'right' = 'left') => {
    doc.setFont('helvetica', bold ? 'bold' : 'normal');
    doc.setFontSize(size);
    doc.setTextColor(...color);
    doc.text(l1(str), x, y, { align });
  };

  let titleX = M;
  const logo = branding?.logoDataUri ? await logoPng(branding.logoDataUri) : null;
  if (logo) {
    const w = Math.min(38, 16 * logo.ratio);
    const h = w / logo.ratio;
    doc.addImage(logo.data, 'PNG', M, 14 + (16 - h) / 2, w, h);
    titleX = M + w + 6;
  }
  text(branding?.reportTitle || 'Resumo executivo de segurança', titleX, 21, 17, INK, true);
  text([branding?.clientName, `Últimas 24 horas até ${now.toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' })}`].filter(Boolean).join('  |  '), titleX, 27.5, 9.5, MUTED);
  doc.setDrawColor(...LINE);
  doc.line(M, 34, W - M, 34);

  text(s.headline, M, 44, 13, INK, true);

  // Ambientes
  let y = 50;
  const gap = 5;
  const cw = (inner - gap * (envs.length - 1)) / Math.max(1, envs.length);
  for (const [i, env] of envs.entries()) {
    const x = M + i * (cw + gap);
    const color = GRADE_RGB[env.posture.grade];
    doc.setFillColor(...SOFT);
    doc.setDrawColor(...LINE);
    doc.roundedRect(x, y, cw, 46, 2, 2, 'FD');
    text(VENDOR_THEMES[env.vendor].label, x + 5, y + 8, 11, INK, true);
    const site = doc.splitTextToSize(l1(env.siteName), cw - 10) as string[];
    text(site[0] ?? '', x + 5, y + 12.8, 8, MUTED);
    text(env.hasData ? String(env.posture.score) : '-', x + 5, y + 25, 24, color, true);
    const scoreW = doc.getTextWidth(env.hasData ? String(env.posture.score) : '-');
    text('de 100', x + 7 + scoreW, y + 25, 8, MUTED);
    text(GRADE_LABEL[env.posture.grade], x + cw - 5, y + 25, 10, color, true, 'right');
    const notes = env.sample
      ? 'Dados de exemplo.'
      : env.partial
        ? 'Nota parcial: regras do firewall não lidas.'
        : [...env.posture.findings].sort((a, b) => b.penalty - a.penalty).slice(0, 2).map((f) => `-${f.penalty} pts: ${f.title}`).join('\n') || 'Nenhum problema encontrado.';
    doc.setFontSize(8);
    doc.setFont('helvetica', 'normal');
    const lines = notes.split('\n').flatMap((t) => doc.splitTextToSize(l1(t), cw - 10) as string[]).slice(0, 4);
    lines.forEach((t, k) => text(t, x + 5, y + 31.5 + k * 3.8, 8, MUTED));
  }

  // Números
  y += 56;
  const kpis: Array<[string, string]> = [
    ['Conexões com a internet', s.missingTraffic.length === envs.length ? '-' : n(s.connections)],
    ['Conexões bloqueadas', s.missingTraffic.length === envs.length ? '-' : n(s.blocked)],
    ['Hora com mais bloqueios', s.peak ? s.peak.hourLabel : '-'],
  ];
  kpis.forEach(([label, value], i) => {
    const x = M + (i * inner) / 3;
    text(label, x, y, 8.5, MUTED);
    text(value, x, y + 8, 17, INK, true);
  });

  // Bloqueios por hora e países
  y += 18;
  const chartW = inner * 0.56;
  text('Bloqueios por hora', M, y, 10.5, INK, true);
  text('Todo o tráfego, inclusive a rede interna', M, y + 4.2, 7.5, MUTED);
  const base = y + 34;
  const max = Math.max(1, ...s.hourly.map((h) => h.blocked));
  const bw = chartW / Math.max(1, s.hourly.length);
  s.hourly.forEach((h, i) => {
    // O texto muda a cor de preenchimento do PDF: define de novo a cada barra
    doc.setFillColor(217, 119, 6);
    const hh = (h.blocked / max) * 26;
    if (hh > 0) doc.rect(M + i * bw, base - hh, bw * 0.72, hh, 'F');
    if (i % 6 === 0) text(h.hourLabel, M + i * bw, base + 4, 7, MUTED);
  });
  doc.line(M, base, M + chartW, base);

  const cx = M + chartW + 10;
  text('Países mais bloqueados', cx, y, 10.5, INK, true);
  if (s.countries.length === 0) text('Sem bloqueios com país identificado.', cx, y + 9, 8.5, MUTED);
  s.countries.forEach((c, i) => {
    const name = countryName(c.code);
    text(name.length > 26 ? `${name.slice(0, 25)}.` : name, cx, y + 9 + i * 6, 9);
    text(n(c.blocked), W - M, y + 9 + i * 6, 9, INK, true, 'right');
  });

  // Ações
  y = base + 15;
  text('O que pede ação', M, y, 12, INK, true);
  autoTable(doc, {
    startY: y + 3,
    margin: { left: M, right: M, bottom: 20 },
    head: [['Prioridade', 'O que encontramos', 'O que recomendamos'].map(l1)],
    body: s.actions.length
      ? s.actions.map((a) => [SEVERITY_LABEL[a.severity], `${a.title} (${a.vendors.map((v) => VENDOR_THEMES[v].label).join(', ')})\n${a.why}`, a.recommendation].map(l1))
      : [['-', 'Nada pendente no momento.', 'Manter o acompanhamento.'].map(l1)],
    theme: 'plain',
    rowPageBreak: 'avoid',
    styles: { fontSize: 9, cellPadding: { top: 2.6, bottom: 2.6, left: 2, right: 3 }, textColor: INK, lineColor: LINE, lineWidth: { bottom: 0.2 } },
    headStyles: { fontSize: 8, textColor: MUTED, fontStyle: 'normal' },
    columnStyles: { 0: { cellWidth: 22, fontStyle: 'bold' }, 1: { cellWidth: 82 } },
    didParseCell: (d) => {
      const action = s.actions[d.row.index];
      if (d.section === 'body' && d.column.index === 0 && action) d.cell.styles.textColor = SEVERITY_RGB[action.severity];
    },
  });

  const pages = doc.getNumberOfPages();
  for (let i = 1; i <= pages; i += 1) {
    doc.setPage(i);
    text(branding?.preparedBy ? `Preparado por ${branding.preparedBy}` : 'NetAnalyzer', M, 287, 8, MUTED);
    text(`${i}/${pages}`, W - M, 287, 8, MUTED, false, 'right');
  }
  return doc;
}

export async function exportExecutivePdf(envs: ExecutiveEnv[], summary: ExecutiveSummary, branding: ReportBranding | null): Promise<void> {
  const doc = await buildExecutivePdf(envs, summary, branding);
  doc.save(`resumo-executivo-${new Date().toISOString().slice(0, 10)}.pdf`);
}
