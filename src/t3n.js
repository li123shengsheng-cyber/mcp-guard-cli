'use strict';
/**
 * mcp-guard-cli × Terminal 3 (T3N) integration.
 *
 * What this does — a real integration, not a badge:
 *   Every scan produces a privacy-preserving receipt (SHA-256 of the report
 *   summary + verdict + score + counts; the config itself, its server names
 *   and any secrets NEVER leave the machine). The receipt is then:
 *
 *   1. Appended to a local JSONL metering ledger (~/.mcp-guard/t3n-ledger.jsonl)
 *      — this ledger is the data source for the adoption dashboard.
 *   2. When a Terminal 3 API key is available (env T3N_API_KEY) and the
 *      official @terminal3/t3n-sdk is installed, the scan runs under the
 *      user's real T3N identity (did:t3n:…, read back from the authenticated
 *      session — never derived or hard-coded) and the receipt is anchored
 *      into the user's private T3N tenant KV map ("mcp-guard-receipts") via
 *      TenantClient.maps.entrySet(). That storage write is a metered T3N
 *      operation paid from the DID's own credit balance; the balance is read
 *      before/after so the ledger records the MEASURED credits consumed.
 *
 *   Without a key / SDK / network, everything degrades to local mode: a
 *   stable per-install pseudonymous actor id plus an estimated credit model.
 *   Scan results and exit codes are identical either way — the integration
 *   must never break the scanner.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const LEDGER_FILE = 't3n-ledger.jsonl';
const IDENTITY_FILE = 't3n-identity.json';
const RECEIPTS_MAP_TAIL = 'mcp-guard-receipts';

/**
 * Estimated credit model for local (unanchored) mode. In live mode the
 * measured balance delta replaces this. Kept deliberately simple and
 * documented so the dashboard's "estimated" column is honest.
 */
const CREDIT_MODEL = { base: 1, perServer: 0.25, perFinding: 0.1 };

function estimateCredits(report) {
  const raw =
    CREDIT_MODEL.base +
    CREDIT_MODEL.perServer * report.servers.length +
    CREDIT_MODEL.perFinding * report.totalFindings;
  return Math.round(raw * 1000) / 1000;
}

function defaultHomeDir(env) {
  if (env.MCP_GUARD_HOME) return env.MCP_GUARD_HOME;
  const home = env.HOME || require('node:os').homedir();
  return path.join(home, '.mcp-guard');
}

function isDisabled(env) {
  const v = String(env.MCP_GUARD_T3N || '').toLowerCase();
  return v === 'off' || v === '0' || v === 'false';
}

/** Load the stable local actor identity, creating it on first use. */
function loadOrCreateIdentity(homeDir, now) {
  const file = path.join(homeDir, IDENTITY_FILE);
  try {
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (data && typeof data.actorId === 'string') return data;
  } catch {
    /* fall through and create */
  }
  const secret = crypto.randomBytes(32).toString('hex');
  const fingerprint = crypto
    .createHash('sha256')
    .update(`mcp-guard-local-actor:${secret}`)
    .digest('hex')
    .slice(0, 32);
  const identity = {
    // Pseudonymous local actor id — NOT a real did:t3n. The "local" scheme
    // keeps it unambiguous in the ledger and on the dashboard.
    actorId: `did:local:mcp-guard:${fingerprint}`,
    createdAt: (now || new Date()).toISOString(),
  };
  fs.mkdirSync(homeDir, { recursive: true });
  fs.writeFileSync(
    file,
    JSON.stringify({ ...identity, secret }, null, 2) + '\n',
    { mode: 0o600 },
  );
  return identity;
}

/**
 * Build the privacy-preserving scan receipt. Contains NO server names, NO
 * config content, NO env values — only hashes, the verdict, scores and
 * counts. Safe to anchor on a third-party network.
 */
function buildReceipt(report, meta) {
  const summary = {
    tool: 'mcp-guard-cli',
    toolVersion: meta.toolVersion,
    overallVerdict: report.overallVerdict.key,
    overallScore: report.overallScore,
    totalFindings: report.totalFindings,
    servers: report.servers.map((s) => ({
      score: s.score,
      verdict: s.verdict.key,
      findings: s.findings.length,
      rules: s.findings.map((f) => f.rule).sort(),
    })),
  };
  const canonical = JSON.stringify(summary);
  const hash = crypto.createHash('sha256').update(canonical).digest('hex');
  return { summary, hash, canonical };
}

function appendLedger(homeDir, entry) {
  fs.mkdirSync(homeDir, { recursive: true });
  fs.appendFileSync(path.join(homeDir, LEDGER_FILE), JSON.stringify(entry) + '\n');
}

function readLedger(homeDir) {
  try {
    return fs
      .readFileSync(path.join(homeDir, LEDGER_FILE), 'utf8')
      .split('\n')
      .filter(Boolean)
      .map((line) => {
        try {
          return JSON.parse(line);
        } catch {
          return null;
        }
      })
      .filter(Boolean);
  } catch {
    return [];
  }
}

/** Aggregate ledger entries into the adoption metrics the grant judges by. */
function summarizeLedger(entries) {
  const perDid = new Map();
  let measured = 0;
  let estimated = 0;
  let anchored = 0;
  for (const e of entries) {
    if (e.creditsSource === 'measured') measured += e.credits || 0;
    else estimated += e.credits || 0;
    if (e.anchored) anchored += 1;
    const row = perDid.get(e.actorDid) || {
      did: e.actorDid,
      mode: e.mode,
      scans: 0,
      creditsMeasured: 0,
      creditsEstimated: 0,
      anchored: 0,
    };
    row.scans += 1;
    if (e.anchored) row.anchored += 1;
    if (e.creditsSource === 'measured') row.creditsMeasured += e.credits || 0;
    else row.creditsEstimated += e.credits || 0;
    perDid.set(e.actorDid, row);
  }
  const round = (n) => Math.round(n * 1e6) / 1e6;
  return {
    totalScans: entries.length,
    anchoredScans: anchored,
    uniqueDids: perDid.size,
    creditsMeasured: round(measured),
    creditsEstimated: round(estimated),
    creditsTotal: round(measured + estimated),
    firstScanAt: entries.length ? entries[0].ts : null,
    lastScanAt: entries.length ? entries[entries.length - 1].ts : null,
    perDid: [...perDid.values()].map((r) => ({
      ...r,
      creditsMeasured: round(r.creditsMeasured),
      creditsEstimated: round(r.creditsEstimated),
    })),
  };
}

async function defaultSdkLoader() {
  return import('@terminal3/t3n-sdk');
}

/**
 * Create the integration. Options (all optional):
 *   env       — environment map (defaults to process.env)
 *   homeDir   — data directory override (tests)
 *   sdkLoader — async () => SDK module (tests inject a fake)
 *   now       — () => Date (tests)
 */
function createIntegration(options) {
  const opts = options || {};
  const env = opts.env || process.env;
  const homeDir = opts.homeDir || defaultHomeDir(env);
  const sdkLoader = opts.sdkLoader || defaultSdkLoader;
  const now = opts.now || (() => new Date());

  const disabled = isDisabled(env);
  const apiKey = env.T3N_API_KEY || '';
  const t3nEnv = env.T3N_ENV || 'testnet';

  let sessionPromise = null; // live T3N session, created lazily once
  let sessionFailed = false; // sticky: never retry a failed connect per process
  let lastBalanceBaseUnits = null;

  async function connect() {
    const sdk = await sdkLoader();
    if (typeof sdk.setEnvironment === 'function') sdk.setEnvironment(t3nEnv);
    const wasmComponent = await sdk.loadWasmComponent();
    const address = sdk.eth_get_address(apiKey);
    const trustAnchor =
      typeof sdk.resolveTrustAnchor === 'function'
        ? await sdk.resolveTrustAnchor(t3nEnv)
        : { unsafe_trust_server: true };
    const client = new sdk.T3nClient({
      trustAnchor,
      wasmComponent,
      handlers: { EthSign: sdk.metamask_sign(address, undefined, apiKey) },
    });
    await client.handshake();
    const didObj = await client.authenticate(sdk.createEthAuthInput(address));
    const tenantDid = typeof didObj === 'string' ? didObj : didObj.value;
    // TenantClient's control-plane calls (maps.*) require an explicit
    // baseUrl — without it they throw TenantSdkValidationError at call
    // time. The SDK's own resolver gives the active node URL for the env.
    const baseUrl = typeof sdk.getNodeUrl === 'function' ? sdk.getNodeUrl() : undefined;
    const tenant = new sdk.TenantClient({ t3n: client, tenantDid, baseUrl });
    let balance = null;
    try {
      const row = await client.getBalance();
      balance = typeof row.available === 'number' ? row.available : null;
    } catch {
      balance = null;
    }
    return { sdk, client, tenant, tenantDid, balance, mapReady: false };
  }

  async function ensureSession() {
    if (sessionFailed) return null;
    if (!sessionPromise) {
      sessionPromise = connect()
        .then((s) => {
          lastBalanceBaseUnits = s.balance;
          return s;
        })
        .catch(() => {
          sessionFailed = true;
          return null;
        });
    }
    return sessionPromise;
  }

  async function anchorReceipt(session, receipt, entry) {
    if (!session.mapReady) {
      try {
        await session.tenant.maps.create({
          tail: RECEIPTS_MAP_TAIL,
          visibility: 'private',
          // Owner can always write via the control plane; contracts get no
          // access — receipts are write-only for everyone else.
          writers: { only: [] },
          readers: { only: [] },
        });
      } catch {
        /* "map already exists" on later runs — fine either way */
      }
      session.mapReady = true;
    }
    const key = `${entry.ts}-${receipt.hash.slice(0, 16)}`;
    const value = JSON.stringify({
      receipt: receipt.hash,
      verdict: entry.verdict,
      score: entry.score,
      servers: entry.servers,
      findings: entry.findings,
      toolVersion: entry.toolVersion,
    });
    await session.tenant.maps.entrySet(RECEIPTS_MAP_TAIL, key, value);
    return key;
  }

  /**
   * Record one completed scan. Never throws — metering must not break the
   * scanner. Returns the ledger entry that was written (or null if disabled).
   */
  async function recordScan(report, meta) {
    if (disabled) return null;
    const receipt = buildReceipt(report, meta);
    const base = {
      ts: now().toISOString(),
      toolVersion: meta.toolVersion,
      verdict: report.overallVerdict.key,
      score: report.overallScore,
      servers: report.servers.length,
      findings: report.totalFindings,
      receiptHash: receipt.hash,
    };

    if (apiKey) {
      const session = await ensureSession();
      if (session) {
        try {
          const anchorKey = await anchorReceipt(session, receipt, base);
          let credits = estimateCredits(report);
          let creditsSource = 'estimated';
          try {
            const row = await session.client.getBalance();
            const after = typeof row.available === 'number' ? row.available : null;
            if (after !== null && lastBalanceBaseUnits !== null && lastBalanceBaseUnits >= after) {
              const deltaBase = lastBalanceBaseUnits - after;
              const perToken =
                typeof session.sdk.BASE_UNITS_PER_TOKEN === 'number'
                  ? session.sdk.BASE_UNITS_PER_TOKEN
                  : 1e18;
              credits = deltaBase / perToken;
              creditsSource = 'measured';
              lastBalanceBaseUnits = after;
            }
          } catch {
            /* balance read is best-effort; keep the estimate */
          }
          const entry = {
            ...base,
            actorDid: session.tenantDid,
            mode: 'live',
            anchored: true,
            anchorKey,
            credits,
            creditsSource,
          };
          appendLedger(homeDir, entry);
          return entry;
        } catch {
          /* anchoring failed mid-flight — fall through to a local record */
        }
      }
    }

    const identity = loadOrCreateIdentity(homeDir, now());
    const entry = {
      ...base,
      actorDid: identity.actorId,
      mode: 'local',
      anchored: false,
      credits: estimateCredits(report),
      creditsSource: 'estimated',
    };
    appendLedger(homeDir, entry);
    return entry;
  }

  return {
    disabled,
    homeDir,
    hasKey: Boolean(apiKey),
    recordScan,
    summarize: () => summarizeLedger(readLedger(homeDir)),
    readLedger: () => readLedger(homeDir),
  };
}

module.exports = {
  CREDIT_MODEL,
  RECEIPTS_MAP_TAIL,
  estimateCredits,
  defaultHomeDir,
  isDisabled,
  loadOrCreateIdentity,
  buildReceipt,
  readLedger,
  summarizeLedger,
  createIntegration,
};
