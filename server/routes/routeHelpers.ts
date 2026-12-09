import type express from 'express';

export type AsyncRouteWrapper = (
  handler: (req: express.Request, res: express.Response) => Promise<void>
) => (req: express.Request, res: express.Response) => void;

export function radarMinutes(req: express.Request): number {
  const raw = Number(req.query.minutes ?? 0);
  return Number.isFinite(raw) && raw > 0 ? Math.min(43200, Math.floor(raw)) : 0;
}

export interface RadarRange {
  fromMs: number;
  toMs: number;
}

/** Intervalo absoluto (?from=&to= em ms desde a época), usado ao arrastar sobre um pico do gráfico. */
export function radarRange(req: express.Request): RadarRange | undefined {
  const fromMs = Number(req.query.from);
  const toMs = Number(req.query.to);
  if (!Number.isFinite(fromMs) || !Number.isFinite(toMs) || fromMs <= 0 || toMs <= fromMs) return undefined;
  if (toMs - fromMs > 43200 * 60_000) return undefined;
  return { fromMs: Math.floor(fromMs), toMs: Math.ceil(toMs) };
}

export function aggTtl(minutes: number): number {
  return minutes > 0 && minutes <= 360 ? 15_000 : 45_000;
}

/** Idade máxima de um resultado servido do cache; acima disso a requisição espera o cálculo novo. */
export function maxStaleMs(ttlMs: number): number {
  return ttlMs <= 15_000 ? 60_000 : 10 * 60_000;
}

/**
 * Cache em memória com renovação em segundo plano (stale-while-revalidate) para agregações
 * pesadas no banco (Behavior, Radares e painéis AWS).
 */
/**
 * Limita quantas agregações pesadas rodam ao mesmo tempo no banco. Sem isso, Hoje + Behavior +
 * relógio + polling ocupavam todas as conexões do pool e até a lista de syslogs e o login esperavam.
 */
export function createLimiter(max: number) {
  let active = 0;
  const queue: Array<() => void> = [];
  return async function limit<T>(fn: () => Promise<T>): Promise<T> {
    if (active >= max) await new Promise<void>((resolve) => queue.push(resolve));
    active += 1;
    try {
      return await fn();
    } finally {
      active -= 1;
      queue.shift()?.();
    }
  };
}

const heavyAggregates = createLimiter(Math.max(1, Number(process.env.AGGREGATE_CONCURRENCY) || 2));

export function createAggregateCache(flushPendingInserts: () => Promise<void>) {
  const aggCache = new Map<string, { at: number; data: unknown }>();
  const aggPending = new Map<string, Promise<{ at: number; data: unknown }>>();

  return async function cachedAggregate<T extends { timedOut: boolean }>(
    key: string,
    ttlMs: number,
    load: () => Promise<T>
  ): Promise<T> {
    const refresh = (): Promise<{ at: number; data: unknown }> => {
      const running = aggPending.get(key);
      if (running) return running;
      const p = (async () => {
        await flushPendingInserts();
        const data = await heavyAggregates(load);
        const entry = { at: Date.now(), data: data as unknown };
        // Resultado que estourou o tempo também fica guardado (pelo TTL): sem isso cada polling
        // relançava a mesma consulta de 60 s e o banco nunca respirava.
        {
          aggCache.set(key, entry);
          while (aggCache.size > 12) {
            const oldest = [...aggCache.entries()].sort((x, y) => x[1].at - y[1].at)[0];
            if (!oldest) break;
            aggCache.delete(oldest[0]);
          }
        }
        return entry;
      })().finally(() => aggPending.delete(key));
      aggPending.set(key, p);
      return p;
    };
    const cached = aggCache.get(key);
    if (cached && Date.now() - cached.at <= maxStaleMs(ttlMs)) {
      if (Date.now() - cached.at > ttlMs) void refresh().catch(() => undefined);
      return cached.data as T;
    }
    return (await refresh()).data as T;
  };
}
