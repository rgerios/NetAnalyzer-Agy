import type { MetricPoint } from '../types.ts';

export interface TimelineRow {
  t: number;
  cpu: number | null;
  mem: number | null;
  conn: number | null;
  rx: number | null;
  tx: number | null;
}

/**
 * Pontos do gráfico em ordem de tempo, com um vazio onde a coleta parou: sem ele a linha ligaria duas
 * leituras distantes e esconderia a falha.
 */
export function fillTimeline(samples: MetricPoint[], bucketSeconds: number): TimelineRow[] {
  // Amostras antigas eram a cada 5 min: abaixo disso não é falha, é o ritmo da coleta
  const gapMs = Math.max(bucketSeconds * 2.5, 12 * 60) * 1000;
  const rows: TimelineRow[] = [];
  for (const s of samples) {
    const t = Date.parse(s.ts);
    const prev = rows[rows.length - 1];
    if (prev && t - prev.t > gapMs) rows.push({ t: prev.t + 1000, cpu: null, mem: null, conn: null, rx: null, tx: null });
    rows.push({ t, cpu: s.cpuPercent, mem: s.memoryPercent, conn: s.activeConnections, rx: s.rxMbps, tx: s.txMbps });
  }
  return rows;
}
