import path from 'node:path';
import express from 'express';
import dotenv from 'dotenv';
import { AuthManager } from './server/authManager.ts';
import { PostgresStore } from './server/database.ts';
import { httpCompressionMiddleware } from './server/httpCompression.ts';
import { createLargeBodyAuthGuard, csrfProtectionMiddleware } from './server/securityGuards.ts';
import { createVendorEngine, type VendorEngineInstance } from './server/vendorEngine.ts';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.resolve(process.cwd(), 'data');
const FW_VENDOR_MODE = String(process.env.FW_VENDOR || 'both').toLowerCase();

const pgStore = new PostgresStore();
const authManager = new AuthManager(DATA_DIR, pgStore);

async function startApp(): Promise<void> {
  const engines: VendorEngineInstance[] = [];
  const bootStartedAt = Date.now();
  // O backend abre a porta antes de carregar o banco: com muitos syslogs acumulados a carga
  // inicial leva minutos e o health check do Docker marcava o container como "unhealthy".
  // Até ficar pronto, a API responde 503 e /api/health informa ready=false.
  let apiRouter: express.Router | null = null;
  let bootError: string | null = null;

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'same-origin');
    next();
  });
  app.use(httpCompressionMiddleware);
  const largeJson = express.json({ limit: '50mb' });
  const largeText = express.text({ limit: '50mb', type: ['text/plain', 'application/octet-stream'] });
  const textIngestPaths = new Set([
    '/api/sonicwall/syslogs/ingest',
    '/api/fortigate/syslogs/ingest',
    '/api/syslogs/ingest',
    '/api/aws/syslogs/ingest',
  ]);
  const largePayloadPaths = new Set([
    ...textIngestPaths,
    '/api/sonicwall/config/import',
    '/api/fortigate/config/import',
    '/api/config/import',
  ]);
  const defaultJson = express.json({ limit: '2mb' });
  app.use(
    createLargeBodyAuthGuard({
      paths: largePayloadPaths,
      isReady: () => apiRouter !== null,
      isAuthenticated: async (req) => {
        await authManager.refreshUsersIfStale();
        return Boolean(authManager.getAuthenticatedUser(req));
      },
    })
  );
  app.use((req, res, next) => {
    const parser = largePayloadPaths.has(req.path) && apiRouter !== null ? largeJson : defaultJson;
    parser(req, res, next);
  });
  app.use((req, res, next) => {
    if (!textIngestPaths.has(req.path) || apiRouter === null) {
      next();
      return;
    }
    largeText(req, res, next);
  });

  // Public health check (sempre responde; "ready" indica se a carga inicial terminou)
  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      ready: apiRouter !== null,
      bootError,
      uptimeSeconds: Math.round((Date.now() - bootStartedAt) / 1000),
      service: 'NetAnalyzer',
      mode: FW_VENDOR_MODE,
      vendors: engines.map((e) => e.vendor),
      storage: pgStore.isEnabled() ? 'postgresql' : 'local-json',
    });
  });

  app.use('/api', (req, res, next) => {
    if (apiRouter) {
      apiRouter(req, res, next);
      return;
    }
    res.setHeader('Retry-After', '5');
    res.status(503).json({
      error: bootError
        ? `Falha ao iniciar: ${bootError}`
        : 'O servidor está carregando os dados do banco. Tente novamente em instantes.',
      ready: false,
    });
  });

  if (process.env.SERVE_STATIC === 'false') {
    app.get('/', (_req, res) => {
      res.json({
        service: 'NetAnalyzer Backend API',
        mode: FW_VENDOR_MODE,
        vendors: engines.map((e) => e.vendor),
        ok: true,
        ready: apiRouter !== null,
        storage: pgStore.isEnabled() ? 'postgresql' : 'local-json',
      });
    });
  } else if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const httpServer = app.listen(PORT, '0.0.0.0', () => {
    console.log(
      `NetAnalyzer (${FW_VENDOR_MODE}) escutando em http://0.0.0.0:${PORT} [storage=${pgStore.isEnabled() ? 'postgresql' : 'local-json'}]; carregando dados...`
    );
  });

  let purgeTimer: NodeJS.Timeout | null = null;
  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[${signal}] Encerrando: gravando dados pendentes...`);
    if (purgeTimer) clearInterval(purgeTimer);
    httpServer.close();
    try {
      await Promise.all(engines.map((e) => e.shutdown()));
      await pgStore.close();
    } catch (err) {
      console.error('Erro ao encerrar:', err);
    }
    process.exit(0);
  };
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));

  // --- Carga pesada (banco, autenticação, motores) ---------------------------------
  const lap = (label: string) =>
    console.log(`[boot] ${label} (${((Date.now() - bootStartedAt) / 1000).toFixed(1)}s desde o início)`);

  try {
    await pgStore.init();
    lap('PostgreSQL pronto');
    await authManager.init();
    lap('Autenticação pronta');

    if (FW_VENDOR_MODE === 'sonicwall' || FW_VENDOR_MODE === 'both') {
      const sw = createVendorEngine({ vendor: 'sonicwall', dataDir: DATA_DIR, pgStore, authManager });
      await sw.init();
      engines.push(sw);
    }
    if (FW_VENDOR_MODE === 'fortigate' || FW_VENDOR_MODE === 'both') {
      const fg = createVendorEngine({ vendor: 'fortigate', dataDir: DATA_DIR, pgStore, authManager });
      await fg.init();
      engines.push(fg);
    }
    if (FW_VENDOR_MODE === 'aws' || FW_VENDOR_MODE === 'both') {
      const aws = createVendorEngine({ vendor: 'aws', dataDir: DATA_DIR, pgStore, authManager });
      await aws.init();
      engines.push(aws);
    }
    lap('Motores iniciados');
  } catch (err) {
    bootError = err instanceof Error ? err.message : String(err);
    console.error('Erro fatal ao iniciar servidor NetAnalyzer:', err);
    process.exit(1);
  }

  // Automatic hourly purge across active vendor engines
  purgeTimer = setInterval(() => {
    for (const eng of engines) {
      void eng.purgeExpired();
    }
  }, 60 * 60 * 1000);

  const api = express.Router();
  api.use(csrfProtectionMiddleware);

  // Shared authentication endpoints (valid across both SonicWall & FortiGate containers)
  api.get('/auth/status', async (req, res) => {
    if (pgStore.isEnabled() && authManager.needsSetup()) {
      await authManager.init();
    }
    res.json(authManager.getStatus(req));
  });

  api.post('/auth/setup', async (req, res) => {
    try {
      const username = String(req.body?.username || '').trim();
      const password = String(req.body?.password || '');
      const createdUser = await authManager.createInitialUser(username, password);
      authManager.setSessionCookie(req, res, createdUser);
      res.json({ ok: true, username: createdUser });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Falha ao configurar acesso inicial.';
      res.status(400).json({ error: msg });
    }
  });

  api.post('/auth/login', async (req, res) => {
    if (pgStore.isEnabled()) {
      await authManager.init();
    }
    if (authManager.needsSetup()) {
      res.status(409).json({ error: 'Configure o usuário administrador inicial primeiro.' });
      return;
    }
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    // Limite de tentativas por IP e por usuário (5 falhas => bloqueio de 15 minutos)
    const lockKeys = [`ip:${req.ip}`, `user:${username.toLowerCase()}`];
    const lockedFor = Math.max(...lockKeys.map((k) => authManager.getLoginLockSeconds(k)));
    if (lockedFor > 0) {
      res.setHeader('Retry-After', String(lockedFor));
      res.status(429).json({
        error: `Muitas tentativas de login. Tente novamente em ${Math.ceil(lockedFor / 60)} minuto(s).`,
      });
      return;
    }
    await authManager.refreshUsersIfStale(true);
    const authedUser = await authManager.authenticateUser(username, password);
    if (!authedUser) {
      for (const k of lockKeys) authManager.registerLoginFailure(k);
      res.status(401).json({ error: 'Usuário ou senha inválidos.' });
      return;
    }
    for (const k of lockKeys) authManager.clearLoginFailures(k);
    authManager.setSessionCookie(req, res, authedUser);
    res.json({ ok: true, username: authedUser });
  });

  api.post('/auth/logout', (req, res) => {
    authManager.clearSessionCookie(req, res);
    res.json({ ok: true });
  });

  // Ações liberadas para um usuário "somente leitura" além de GET/HEAD: nenhuma cria, edita nem
  // apaga configuração — são consultas/diagnósticos (pergunta à IA, ping/whois, exportar comandos de
  // referência, reconhecer alertas já existentes).
  const VIEWER_SAFE_ACTIONS = new Set([
    '/ai/chat',
    '/troubleshooting/test',
    '/export/cli',
    '/alerts/ack',
    '/alerts/unack',
    '/alerts/ack-all',
  ]);
  const VENDOR_PREFIXES = ['sonicwall', 'fortigate', 'aws'] as const;
  function vendorAndSuffixFor(reqPath: string): { vendor: string; suffix: string } {
    for (const v of VENDOR_PREFIXES) {
      if (reqPath === `/${v}` || reqPath.startsWith(`/${v}/`)) {
        return { vendor: v, suffix: reqPath.slice(v.length + 1) || '/' };
      }
    }
    // Chamada antiga sem prefixo de vendor: cai no router do SonicWall (ver fallback abaixo)
    return { vendor: 'sonicwall', suffix: reqPath };
  }

  // Auth guard protecting all remaining /api/* routes (including /api/sonicwall/* and /api/fortigate/*)
  api.use(async (req, res, next) => {
    if (
      req.path === '/auth/status' ||
      req.path === '/auth/setup' ||
      req.path === '/auth/login' ||
      req.path === '/auth/logout' ||
      req.path === '/auth/change-password'
    ) {
      next();
      return;
    }
    // Reload users from PostgreSQL if user was created on the companion backend container
    if (pgStore.isEnabled() && authManager.needsSetup()) {
      await authManager.init();
    }
    await authManager.refreshUsersIfStale();
    const user = authManager.getAuthenticatedUser(req);
    if (!user) {
      res.status(401).json({ error: 'Sessão não autenticada. Faça login para continuar.' });
      return;
    }
    res.locals.username = user;
    const access = authManager.getUserAccess(user);
    const role = access?.role ?? 'admin';
    res.locals.role = role;
    if (role === 'viewer') {
      if (req.path === '/auth/users' || req.path.startsWith('/auth/users/')) {
        res.status(403).json({ error: 'Acesso restrito ao administrador.' });
        return;
      }
      const { vendor, suffix } = vendorAndSuffixFor(req.path);
      if (!(access?.vendors ?? []).map(String).includes(vendor)) {
        res.status(403).json({ error: `Seu usuário não tem acesso ao ambiente ${vendor}.` });
        return;
      }
      if (req.method !== 'GET' && req.method !== 'HEAD' && !VIEWER_SAFE_ACTIONS.has(suffix)) {
        res.status(403).json({
          error: 'Seu usuário tem acesso somente leitura: não é possível incluir, alterar ou excluir configurações.',
        });
        return;
      }
    }
    next();
  });

  // --- Gerenciamento de usuários (admin apenas) -------------------------------------
  const requireAdmin = (req: express.Request, res: express.Response): boolean => {
    if (res.locals.role !== 'admin') {
      res.status(403).json({ error: 'Acesso restrito ao administrador.' });
      return false;
    }
    return true;
  };

  api.get('/auth/users', (req, res) => {
    if (!requireAdmin(req, res)) return;
    res.json({ users: authManager.listUsers() });
  });

  api.post('/auth/users', async (req, res) => {
    if (!requireAdmin(req, res)) return;
    try {
      const username = String(req.body?.username || '');
      const password = String(req.body?.password || '');
      const role = req.body?.role === 'viewer' ? 'viewer' : 'admin';
      const vendors = Array.isArray(req.body?.vendors) ? (req.body.vendors as unknown[]).map(String) : [];
      const created = await authManager.createUser(username, password, role, vendors);
      res.json({ ok: true, username: created });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Não foi possível criar o usuário.' });
    }
  });

  api.patch('/auth/users/:username', async (req, res) => {
    if (!requireAdmin(req, res)) return;
    try {
      const role = req.body?.role === 'viewer' ? 'viewer' : 'admin';
      const vendors = Array.isArray(req.body?.vendors) ? (req.body.vendors as unknown[]).map(String) : [];
      await authManager.updateUserAccess(req.params.username, role, vendors);
      res.json({ ok: true });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Não foi possível atualizar o usuário.' });
    }
  });

  api.delete('/auth/users/:username', async (req, res) => {
    if (!requireAdmin(req, res)) return;
    try {
      await authManager.deleteUser(req.params.username);
      res.json({ ok: true });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Não foi possível remover o usuário.' });
    }
  });

  api.post('/auth/change-password', async (req, res) => {
    const username = authManager.getAuthenticatedUser(req);
    if (!username) {
      res.status(401).json({ error: 'Não autenticado.' });
      return;
    }
    try {
      const currentPassword = String(req.body?.currentPassword || '');
      const newPassword = String(req.body?.newPassword || '');
      await authManager.changePassword(username, currentPassword, newPassword);
      // A troca invalida as sessões antigas; renova o cookie desta sessão.
      authManager.setSessionCookie(req, res, username);
      res.json({ ok: true });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Não foi possível alterar a senha.';
      res.status(400).json({ error: msg });
    }
  });

  for (const eng of engines) {
    api.use(`/${eng.vendor}`, eng.router);
  }

  // Backward-compatible fallback for single-vendor calls
  const sonic = engines.find((e) => e.vendor === 'sonicwall');
  if (sonic) {
    api.use(sonic.router);
  }

  apiRouter = api;
  console.log(
    `NetAnalyzer (${FW_VENDOR_MODE}) pronto em http://0.0.0.0:${PORT} [storage=${pgStore.isEnabled() ? 'postgresql' : 'local-json'}] em ${((Date.now() - bootStartedAt) / 1000).toFixed(1)}s`
  );
}

startApp().catch((err) => {
  console.error('Erro fatal ao iniciar servidor NetAnalyzer:', err);
  process.exit(1);
});
