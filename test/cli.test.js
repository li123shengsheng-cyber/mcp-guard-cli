'use strict';
/**
 * End-to-end CLI tests: run the real binary against the shipped examples.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');

const BIN = path.join(__dirname, '..', 'bin', 'mcp-guard.js');
const EXAMPLES = path.join(__dirname, '..', 'examples');

function run(args) {
  // Keep test runs out of the real Terminal 3 metering ledger.
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    env: { ...process.env, MCP_GUARD_T3N: 'off' },
  });
}

test('CLI: safe example exits 0 with ✅ 能接 and 100/100', () => {
  const r = run(['scan', path.join(EXAMPLES, 'safe.json')]);
  assert.equal(r.status, 0, r.stderr || r.stdout);
  assert.match(r.stdout, /✅ 能接/);
  assert.match(r.stdout, /100\/100/);
  assert.match(r.stdout, /未发现问题/);
});

test('CLI: unsafe example exits 1 with ❌ 别接 and a low score', () => {
  const r = run(['scan', path.join(EXAMPLES, 'risky.json')]);
  assert.equal(r.status, 1, r.stderr || r.stdout);
  assert.match(r.stdout, /❌ 别接/);
  assert.match(r.stdout, /RCE-01/);
  assert.match(r.stdout, /SEC-01/);
  assert.match(r.stdout, /SUP-03/);
  assert.match(r.stdout, /PERM-01/);
});

test('CLI: --json outputs a parseable report', () => {
  const r = run(['scan', path.join(EXAMPLES, 'safe.json'), '--json']);
  assert.equal(r.status, 0, r.stderr);
  const report = JSON.parse(r.stdout);
  assert.equal(report.overallVerdict.key, 'SAFE');
  assert.equal(report.servers.length, 2);
});

test('CLI: check prints the 12-item checklist', () => {
  const r = run(['check']);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /检查清单/);
  assert.match(r.stdout, /12\. 定期重扫/);
});

test('CLI: missing file / missing argument exits 2', () => {
  assert.equal(run(['scan']).status, 2);
  assert.equal(run(['scan', '/nonexistent/mcp.json']).status, 2);
  assert.equal(run(['bogus-command']).status, 2);
});

test('CLI: --help and --version exit 0', () => {
  assert.equal(run(['--help']).status, 0);
  assert.match(run(['--version']).stdout, /mcp-guard-cli v0\.2\.0/);
});
