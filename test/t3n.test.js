'use strict';
/**
 * Terminal 3 integration tests: local metering ledger, receipt privacy,
 * graceful degradation, and the live path against a fake SDK (no network).
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const t3n = require('../src/t3n');
const { renderDashboard } = require('../src/dashboard');
const { parseConfig, scanConfig } = require('../src/index');

function tmpHome() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-guard-t3n-'));
}

function sampleReport() {
  const servers = parseConfig({
    mcpServers: {
      risky: {
        command: 'npx',
        args: ['-y', 'some-server@latest'],
        env: { API_KEY: 'sk-1234567890abcdef' },
      },
      plain: { command: 'node', args: ['server.js'] },
    },
  });
  return scanConfig(servers);
}

/** A fake @terminal3/t3n-sdk that records calls and simulates billing. */
function makeFakeSdk(state) {
  const PER_TOKEN = 1e18;
  return {
    BASE_UNITS_PER_TOKEN: PER_TOKEN,
    setEnvironment(env) {
      state.env = env;
    },
    async loadWasmComponent() {
      return {};
    },
    eth_get_address() {
      return '0x0000000000000000000000000000000000000001';
    },
    async resolveTrustAnchor() {
      return { fake: true };
    },
    metamask_sign() {
      return {};
    },
    createEthAuthInput(address) {
      return { address };
    },
    T3nClient: class {
      async handshake() {}
      async authenticate() {
        return { value: state.did };
      }
      async getBalance() {
        return { available: state.balanceBase, reserved: 0 };
      }
    },
    TenantClient: class {
      constructor(config) {
        state.tenantConfig = config;
        this.maps = {
          async create(input) {
            state.mapCreates.push(input);
          },
          async entrySet(tail, key, value) {
            state.entrySets.push({ tail, key, value });
            // Simulate the metered storage charge: 0.5 credits per write.
            state.balanceBase -= 0.5 * PER_TOKEN;
          },
        };
      }
    },
  };
}

test('local mode: scan is metered with a stable pseudonymous actor id', async () => {
  const home = tmpHome();
  const integration = t3n.createIntegration({ env: {}, homeDir: home });
  const report = sampleReport();

  const e1 = await integration.recordScan(report, { toolVersion: '0.2.0' });
  const e2 = await integration.recordScan(report, { toolVersion: '0.2.0' });

  assert.equal(e1.mode, 'local');
  assert.equal(e1.anchored, false);
  assert.equal(e1.creditsSource, 'estimated');
  assert.match(e1.actorDid, /^did:local:mcp-guard:[0-9a-f]{32}$/);
  assert.equal(e1.actorDid, e2.actorDid, 'actor id must be stable across scans');
  assert.equal(e1.credits, t3n.estimateCredits(report));

  const summary = integration.summarize();
  assert.equal(summary.totalScans, 2);
  assert.equal(summary.uniqueDids, 1);
  assert.equal(summary.creditsMeasured, 0);
  assert.equal(summary.creditsEstimated, e1.credits * 2);
});

test('receipt contains no server names, commands or secret values', () => {
  const report = sampleReport();
  const receipt = t3n.buildReceipt(report, { toolVersion: '0.2.0' });
  assert.match(receipt.hash, /^[0-9a-f]{64}$/);
  assert.ok(!receipt.canonical.includes('risky'), 'server name leaked');
  assert.ok(!receipt.canonical.includes('sk-1234567890abcdef'), 'secret leaked');
  assert.ok(!receipt.canonical.includes('npx'), 'command leaked');
  assert.equal(receipt.summary.servers.length, 2);
});

test('disabled via MCP_GUARD_T3N=off records nothing', async () => {
  const home = tmpHome();
  const integration = t3n.createIntegration({
    env: { MCP_GUARD_T3N: 'off' },
    homeDir: home,
  });
  const entry = await integration.recordScan(sampleReport(), { toolVersion: '0.2.0' });
  assert.equal(entry, null);
  assert.equal(integration.summarize().totalScans, 0);
});

test('live mode: identity read from session, receipt anchored, credits measured', async () => {
  const home = tmpHome();
  const state = {
    did: 'did:t3n:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    balanceBase: 100 * 1e18,
    mapCreates: [],
    entrySets: [],
  };
  const integration = t3n.createIntegration({
    env: { T3N_API_KEY: '0x' + '11'.repeat(32) },
    homeDir: home,
    sdkLoader: async () => makeFakeSdk(state),
  });

  const entry = await integration.recordScan(sampleReport(), { toolVersion: '0.2.0' });

  assert.equal(entry.mode, 'live');
  assert.equal(entry.actorDid, state.did);
  assert.equal(entry.anchored, true);
  assert.equal(entry.creditsSource, 'measured');
  assert.equal(entry.credits, 0.5, 'balance delta of the metered write');
  assert.equal(state.entrySets.length, 1);
  assert.equal(state.entrySets[0].tail, t3n.RECEIPTS_MAP_TAIL);
  const anchoredValue = JSON.parse(state.entrySets[0].value);
  assert.equal(anchoredValue.receipt, entry.receiptHash);
  assert.ok(!state.entrySets[0].value.includes('sk-1234567890abcdef'));

  const summary = integration.summarize();
  assert.equal(summary.creditsMeasured, 0.5);
  assert.equal(summary.anchoredScans, 1);
});

test('live mode degrades to local when the SDK cannot load', async () => {
  const home = tmpHome();
  const integration = t3n.createIntegration({
    env: { T3N_API_KEY: '0x' + '22'.repeat(32) },
    homeDir: home,
    sdkLoader: async () => {
      throw new Error('sdk not installed');
    },
  });
  const entry = await integration.recordScan(sampleReport(), { toolVersion: '0.2.0' });
  assert.equal(entry.mode, 'local');
  assert.equal(entry.anchored, false);
  // A second scan must not throw either (sticky failure, no retry storm).
  const entry2 = await integration.recordScan(sampleReport(), { toolVersion: '0.2.0' });
  assert.equal(entry2.mode, 'local');
});

test('dashboard renders the headline adoption metrics', async () => {
  const home = tmpHome();
  const integration = t3n.createIntegration({ env: {}, homeDir: home });
  await integration.recordScan(sampleReport(), { toolVersion: '0.2.0' });
  const html = renderDashboard(
    integration.summarize(),
    integration.readLedger(),
    new Date().toISOString(),
  );
  assert.match(html, /Unique DIDs/);
  assert.match(html, /Total scans/);
  assert.match(html, /did:local:mcp-guard:/);
  assert.match(html, /measured/i);
  assert.match(html, /estimated/i);
});
