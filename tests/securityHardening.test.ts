import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import { AuthManager } from '../server/authManager.ts';
import { PostgresStore } from '../server/database.ts';
import {
  assertSafeApplianceTarget,
  createLargeBodyAuthGuard,
  UnsafeOutboundUrlError,
} from '../server/securityGuards.ts';
import { createVendorEngine } from '../server/vendorEngine.ts';

const listen = (app: express.Express): Promise<{ server: Server; base: string }> =>
  new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      resolve({ server, base: `http://127.0.0.1:${(server.address() as AddressInfo).port}` });
    });
  });

const close = (server: Server): Promise<void> =>
  new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections();
  });

describe('assertSafeApplianceTarget (SSRF nas conexões com firewalls)', () => {
  it('permite IPs privados e públicos, onde os firewalls realmente ficam', async () => {
    assert.equal(await assertSafeApplianceTarget({ host: '192.168.1.1', port: 443, protocol: 'https' }), '192.168.1.1');
    assert.equal(await assertSafeApplianceTarget({ host: '10.20.30.40', port: 8443, protocol: 'https' }), '10.20.30.40');
    assert.equal(await assertSafeApplianceTarget({ host: '172.16.0.1', port: 80, protocol: 'http' }), '172.16.0.1');
    assert.equal(await assertSafeApplianceTarget({ host: '8.8.8.8', port: 443, protocol: 'https' }), '8.8.8.8');
  });

  it('remove esquema e barra final do host', async () => {
    assert.equal(
      await assertSafeApplianceTarget({ host: 'https://192.168.1.1/', port: 443, protocol: 'https' }),
      '192.168.1.1'
    );
  });

  it('bloqueia metadata de nuvem e link-local', async () => {
    for (const host of ['169.254.169.254', '169.254.170.2', '100.100.100.200', 'metadata.google.internal']) {
      await assert.rejects(
        assertSafeApplianceTarget({ host, port: 80, protocol: 'http' }),
        UnsafeOutboundUrlError,
        host
      );
    }
  });

  it('bloqueia loopback e localhost', async () => {
    for (const host of ['127.0.0.1', '127.1.2.3', 'localhost', 'foo.localhost', '::1']) {
      await assert.rejects(
        assertSafeApplianceTarget({ host, port: 443, protocol: 'https' }),
        UnsafeOutboundUrlError,
        host
      );
    }
  });

  it('bloqueia os serviços internos da stack Docker', async () => {
    for (const host of ['db', 'postgres', 'backend-sonicwall', 'backend-fortigate', 'backend-aws', 'frontend']) {
      await assert.rejects(
        assertSafeApplianceTarget({ host, port: 5432, protocol: 'http' }),
        UnsafeOutboundUrlError,
        host
      );
    }
  });

  it('bloqueia IPv4 mapeado em IPv6 apontando para metadata', async () => {
    await assert.rejects(
      assertSafeApplianceTarget({ host: '::ffff:169.254.169.254', port: 80, protocol: 'http' }),
      UnsafeOutboundUrlError
    );
  });

  it('rejeita hosts com caminho, credenciais ou caracteres que confundem o parser de URL', async () => {
    for (const host of [
      'evil.com@10.0.0.1',
      '10.0.0.1/admin',
      '10.0.0.1?x=1',
      '10.0.0.1#frag',
      'a b',
      '10.0.0.1\\@169.254.169.254',
      '',
      '   ',
    ]) {
      await assert.rejects(
        assertSafeApplianceTarget({ host, port: 443, protocol: 'https' }),
        UnsafeOutboundUrlError,
        JSON.stringify(host)
      );
    }
  });

  it('rejeita portas inválidas', async () => {
    for (const port of [0, -1, 65536, 1.5, Number.NaN]) {
      await assert.rejects(
        assertSafeApplianceTarget({ host: '192.168.1.1', port, protocol: 'https' }),
        UnsafeOutboundUrlError,
        String(port)
      );
    }
  });
});

describe('createLargeBodyAuthGuard (corpo grande só com sessão)', () => {
  const buildApp = (opts: { ready: boolean; authenticated: (req: express.Request) => boolean | Promise<boolean> }) => {
    const reached = { handler: 0 };
    const paths = new Set(['/api/x/syslogs/ingest']);
    const app = express();
    app.use(
      createLargeBodyAuthGuard({
        paths,
        isReady: () => opts.ready,
        isAuthenticated: opts.authenticated,
      })
    );
    app.use(express.json({ limit: '50mb' }));
    app.post('/api/x/syslogs/ingest', (req, res) => {
      reached.handler += 1;
      res.json({ ok: true, size: JSON.stringify(req.body).length });
    });
    app.post('/api/other', (_req, res) => {
      reached.handler += 1;
      res.json({ ok: true });
    });
    return { app, reached };
  };

  const bigBody = JSON.stringify({ content: 'a'.repeat(1024 * 1024) });
  const post = (url: string, headers: Record<string, string> = {}) =>
    fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: bigBody,
    });

  it('responde 401 sem sessão, sem chegar ao parser nem ao handler', async () => {
    const { app, reached } = buildApp({ ready: true, authenticated: () => false });
    const { server, base } = await listen(app);
    try {
      const res = await post(`${base}/api/x/syslogs/ingest`);
      assert.equal(res.status, 401);
      assert.equal(reached.handler, 0);
    } finally {
      await close(server);
    }
  });

  it('deixa passar com sessão válida', async () => {
    const { app, reached } = buildApp({
      ready: true,
      authenticated: (req) => req.headers['x-session'] === 'ok',
    });
    const { server, base } = await listen(app);
    try {
      const res = await post(`${base}/api/x/syslogs/ingest`, { 'x-session': 'ok' });
      assert.equal(res.status, 200);
      assert.equal(reached.handler, 1);
    } finally {
      await close(server);
    }
  });

  it('não interfere em caminhos fora da lista de corpos grandes', async () => {
    const { app, reached } = buildApp({ ready: true, authenticated: () => false });
    const { server, base } = await listen(app);
    try {
      const res = await fetch(`${base}/api/other`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
      });
      assert.equal(res.status, 200);
      assert.equal(reached.handler, 1);
    } finally {
      await close(server);
    }
  });

  it('deixa passar enquanto o backend ainda carrega (a API responde 503 mais adiante)', async () => {
    const { app } = buildApp({ ready: false, authenticated: () => false });
    const { server, base } = await listen(app);
    try {
      const res = await post(`${base}/api/x/syslogs/ingest`);
      assert.equal(res.status, 200);
    } finally {
      await close(server);
    }
  });

  it('trata falha ao verificar a sessão como não autenticado', async () => {
    const { app, reached } = buildApp({
      ready: true,
      authenticated: async () => {
        throw new Error('banco indisponível');
      },
    });
    const { server, base } = await listen(app);
    try {
      const res = await post(`${base}/api/x/syslogs/ingest`);
      assert.equal(res.status, 401);
      assert.equal(reached.handler, 0);
    } finally {
      await close(server);
    }
  });
});

describe('createVendorEngine: TLS estrito por padrão e SSRF na conexão', () => {
  const withEngine = async (run: (base: string) => Promise<void>) => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'netanalyzer-hardening-'));
    const prevIntel = process.env.INTEL_AUTO_UPDATE;
    const prevUdp = process.env.SYSLOG_UDP_AUTOSTART;
    process.env.INTEL_AUTO_UPDATE = 'false';
    process.env.SYSLOG_UDP_AUTOSTART = 'false';
    let server: Server | null = null;
    let eng: Awaited<ReturnType<typeof createVendorEngine>> | null = null;
    try {
      const pgStore = new PostgresStore('');
      const auth = new AuthManager(tmpDir, pgStore);
      await auth.init();
      eng = createVendorEngine({ vendor: 'sonicwall', dataDir: tmpDir, pgStore, authManager: auth });
      await eng.init();
      const app = express();
      app.use(express.json());
      app.use(eng.router);
      const started = await listen(app);
      server = started.server;
      await run(started.base);
    } finally {
      if (server) await close(server);
      if (eng) await eng.shutdown();
      if (prevIntel === undefined) delete process.env.INTEL_AUTO_UPDATE;
      else process.env.INTEL_AUTO_UPDATE = prevIntel;
      if (prevUdp === undefined) delete process.env.SYSLOG_UDP_AUTOSTART;
      else process.env.SYSLOG_UDP_AUTOSTART = prevUdp;
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  };

  const postJson = (url: string, body: unknown) =>
    fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });

  it('ignoreTlsErrors só fica ligado quando enviado explicitamente como true', async () => {
    await withEngine(async (base) => {
      const noConn = await (await postJson(`${base}/sites`, { name: 'Sem conexão', select: false })).json();
      assert.equal(noConn.site.connection.ignoreTlsErrors, false);

      const omitted = await (
        await postJson(`${base}/sites`, {
          name: 'Omitido',
          select: false,
          connection: { host: '192.168.1.1', port: 443, protocol: 'https', username: 'admin' },
        })
      ).json();
      assert.equal(omitted.site.connection.ignoreTlsErrors, false);

      const explicitFalse = await (
        await postJson(`${base}/sites`, {
          name: 'Falso',
          select: false,
          connection: { host: '192.168.1.2', ignoreTlsErrors: false },
        })
      ).json();
      assert.equal(explicitFalse.site.connection.ignoreTlsErrors, false);

      const explicitTrue = await (
        await postJson(`${base}/sites`, {
          name: 'Verdadeiro',
          select: false,
          connection: { host: '192.168.1.3', ignoreTlsErrors: true },
        })
      ).json();
      assert.equal(explicitTrue.site.connection.ignoreTlsErrors, true);
    });
  });

  it('a conexão com o firewall recusa destinos de metadata, loopback e serviços internos', async () => {
    await withEngine(async (base) => {
      const cases: Array<[string, RegExp]> = [
        ['169.254.169.254', /metadata|link-local/i],
        ['127.0.0.1', /loopback/i],
        ['localhost', /local/i],
        ['db', /interno/i],
        ['backend-aws', /interno/i],
        ['evil@10.0.0.1', /inválido/i],
      ];
      for (const [host, pattern] of cases) {
        const res = await postJson(`${base}/firewall/audit`, {
          host,
          port: 443,
          protocol: 'https',
          username: 'admin',
          password: 'x',
        });
        const body = await res.json();
        assert.equal(res.status, 502, host);
        assert.match(String(body.error), pattern, host);
      }
    });
  });

  it('a conexão recusa porta inválida antes de qualquer tentativa de rede', async () => {
    await withEngine(async (base) => {
      const res = await postJson(`${base}/firewall/audit`, {
        host: '192.168.1.1',
        port: 70000,
        protocol: 'https',
        username: 'admin',
        password: 'x',
      });
      assert.equal(res.status, 502);
      assert.match(String((await res.json()).error), /porta/i);
    });
  });
});
