import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import { it } from 'node:test';
import express from 'express';
import { vendorAndSuffixFor } from '../server/vendorAccess.ts';

it('identifica o ambiente da chamada, com ou sem prefixo', () => {
  assert.deepEqual(vendorAndSuffixFor('/fortigate/ai/chat'), { vendor: 'fortigate', suffix: '/ai/chat' });
  assert.deepEqual(vendorAndSuffixFor('/aws'), { vendor: 'aws', suffix: '/' });
  assert.deepEqual(vendorAndSuffixFor('/overview'), { vendor: 'sonicwall', suffix: '/overview' });
  assert.equal(vendorAndSuffixFor('/fortigate-x/overview').vendor, 'sonicwall');
});

it('concorda com o Express sobre o ambiente, seja qual for a escrita do endereço', async () => {
  const app = express();
  app.use((req, res, next) => {
    res.locals.checked = vendorAndSuffixFor(req.path).vendor;
    next();
  });
  for (const v of ['sonicwall', 'fortigate', 'aws']) app.use(`/${v}`, (_req, res) => { res.json([res.locals.checked, v]); });
  app.use((_req, res) => { res.json([res.locals.checked, 'sonicwall']); });
  const server = app.listen(0, '127.0.0.1');
  await new Promise((ok) => server.once('listening', ok));
  try {
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    for (const p of ['/fortigate/overview', '/FORTIGATE/overview', '/FortiGate', '/AWS/overview', '/aWs/', '/SonicWall/overview', '/%66ortigate/overview', '//fortigate/overview', '/overview']) {
      const [checked, served] = (await (await fetch(base + p)).json()) as string[];
      assert.equal(checked, served, p);
    }
    assert.deepEqual(await (await fetch(`${base}/FORTIGATE/x`)).json(), ['fortigate', 'fortigate']);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
