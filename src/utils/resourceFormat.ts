/** Períodos, eixos e unidades usados nas telas e no relatório de consumo. */
export const RANGES = [
  { hours: 1, label: '1 h' },
  { hours: 6, label: '6 h' },
  { hours: 24, label: '24 h' },
  { hours: 168, label: '7 d' },
  { hours: 720, label: '30 d' },
];

export function formatTick(ms: number, hours: number): string {
  const d = new Date(ms);
  if (hours > 168) return d.toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit' });
  return hours > 24
    ? `${d.toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit' })}h`
    : d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
}

/** Marcas do eixo distribuídas pelo período inteiro, em horários redondos. */
export function axisTicks(fromMs: number, toMs: number, hours: number): number[] {
  const stepMin = hours <= 1 ? 10 : hours <= 6 ? 60 : hours <= 24 ? 240 : hours <= 168 ? 1440 : 5760;
  const step = stepMin * 60_000;
  const offset = new Date(toMs).getTimezoneOffset() * 60_000;
  const ticks: number[] = [];
  for (let t = Math.ceil((fromMs - offset) / step) * step + offset; t <= toMs; t += step) ticks.push(t);
  return ticks;
}

export const fmtMbps = (v: number) => {
  const n = (x: number, d: number) => x.toLocaleString('pt-BR', { minimumFractionDigits: d, maximumFractionDigits: d });
  return v >= 1000 ? `${n(v / 1000, 2)} Gbps` : `${n(v, 1)} Mbps`;
};
export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return 'nunca';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('pt-BR', {
    day: '2-digit',
    month: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function fmtBytes(n: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let v = n;
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i += 1;
  }
  return `${v.toLocaleString('pt-BR', { maximumFractionDigits: v < 100 && i > 0 ? 1 : 0 })} ${units[i]}`;
}
