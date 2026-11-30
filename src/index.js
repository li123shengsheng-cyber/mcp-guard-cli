'use strict';
/**
 * mcp-guard-cli — core: parse an MCP config, run the rules, score it.
 * Zero dependencies, Node.js 18+.
 */

const fs = require('node:fs');
const { RULES, SEVERITY_POINTS } = require('./rules');

const VERDICTS = [
  { min: 80, key: 'SAFE', label: '✅ 能接', en: 'SAFE — safe to connect' },
  { min: 50, key: 'CAUTION', label: '⚠️ 谨慎', en: 'CAUTION — review the risks first' },
  { min: 0, key: 'DO_NOT_CONNECT', label: '❌ 别接', en: 'DO NOT CONNECT' },
];

function verdictFor(score) {
  for (const v of VERDICTS) {
    if (score >= v.min) return v;
  }
  return VERDICTS[VERDICTS.length - 1];
}

/** Normalize one raw server entry into a predictable shape. */
function normalizeServer(name, raw) {
  const entry = raw && typeof raw === 'object' ? raw : {};
  return {
    name,
    command: typeof entry.command === 'string' ? entry.command : '',
    args: Array.isArray(entry.args)
      ? entry.args.map((a) => String(a))
      : [],
    env:
      entry.env && typeof entry.env === 'object' && !Array.isArray(entry.env)
        ? entry.env
        : {},
    url: typeof entry.url === 'string' ? entry.url : '',
    cwd: typeof entry.cwd === 'string' ? entry.cwd : '',
    raw: entry,
  };
}

/**
 * Parse a parsed-JSON MCP config into a list of normalized servers.
 * Accepts Claude Desktop / Claude Code style `{ mcpServers: {...} }`,
 * VS Code style `{ servers: {...} }`, or a single bare server object
 * `{ command, args, env }`.
 */
function parseConfig(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error('配置文件顶层必须是一个 JSON 对象');
  }
  let serversObj = null;
  if (data.mcpServers && typeof data.mcpServers === 'object') {
    serversObj = data.mcpServers;
  } else if (data.servers && typeof data.servers === 'object') {
    serversObj = data.servers;
  } else if (data.command || data.url) {
    serversObj = { default: data };
  } else {
    throw new Error(
      '没有找到任何 server：配置里需要 mcpServers（或 servers）对象，或单个含 command / url 的 server',
    );
  }
  const servers = Object.entries(serversObj).map(([name, raw]) =>
    normalizeServer(name, raw),
  );
  if (servers.length === 0) {
    throw new Error('mcpServers 为空，没有可扫描的 server');
  }
  return servers;
}

function loadConfigFile(filePath) {
  let text;
  try {
    text = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    throw new Error(`读不到配置文件 ${filePath}：${err.message}`);
  }
  let data;
  try {
    data = JSON.parse(text);
  } catch (err) {
    throw new Error(`配置文件不是合法 JSON：${err.message}`);
  }
  return parseConfig(data);
}

/** Build the cross-server context used by config-level rules (e.g. SEC-05). */
function buildContext(servers) {
  const secretOwners = new Map();
  for (const server of servers) {
    for (const [, value] of Object.entries(server.env)) {
      if (typeof value !== 'string' || value.length < 16) continue;
      if (!secretOwners.has(value)) secretOwners.set(value, new Set());
      secretOwners.get(value).add(server.name);
    }
  }
  return { secretOwners, servers };
}

/** Run every rule against one server; returns the finding list. */
function scanServer(server, ctx) {
  const findings = [];
  for (const rule of RULES) {
    let evidence = null;
    try {
      evidence = rule.check(server, ctx);
    } catch {
      evidence = null; // a broken rule must never crash the scan
    }
    if (evidence) {
      findings.push({
        rule: rule.id,
        category: rule.category,
        severity: rule.severity,
        points: SEVERITY_POINTS[rule.severity],
        title: rule.title,
        evidence,
        fix: rule.fix,
      });
    }
  }
  return findings;
}

function scoreFindings(findings) {
  const deducted = findings.reduce((sum, f) => sum + f.points, 0);
  return Math.max(0, 100 - deducted);
}

/** Scan a whole config: returns per-server results + an overall verdict. */
function scanConfig(servers) {
  const ctx = buildContext(servers);
  const results = servers.map((server) => {
    const findings = scanServer(server, ctx);
    const score = scoreFindings(findings);
    const verdict = verdictFor(score);
    return { name: server.name, score, verdict, findings };
  });
  const worst = results.reduce((a, b) => (a.score <= b.score ? a : b));
  return {
    servers: results,
    overallScore: worst.score,
    overallVerdict: worst.verdict,
    totalFindings: results.reduce((n, r) => n + r.findings.length, 0),
  };
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

function formatServerReport(result) {
  const lines = [];
  lines.push(
    `  ${result.name}  ·  结论 / Verdict: ${result.verdict.label}   安全分 / Score: ${result.score}/100`,
  );
  if (result.findings.length === 0) {
    lines.push('    未发现问题 / No issues found.');
    return lines.join('\n');
  }
  const bySeverity = { critical: [], high: [], medium: [], low: [] };
  for (const f of result.findings) bySeverity[f.severity].push(f);
  for (const sev of ['critical', 'high', 'medium', 'low']) {
    for (const f of bySeverity[sev]) {
      const tag = { critical: '严重', high: '高危', medium: '中危', low: '低危' }[sev];
      lines.push(`    [${tag}][${f.rule}] ${f.title}`);
      lines.push(`      证据：${f.evidence}`);
      lines.push(`      建议：${f.fix}`);
    }
  }
  return lines.join('\n');
}

function formatReport(report) {
  const lines = [];
  lines.push('mcp-guard-cli 扫描报告 / Scan report');
  lines.push('----------------------------------------');
  for (const r of report.servers) {
    lines.push(formatServerReport(r));
    lines.push('');
  }
  lines.push(
    `总体结论 / Overall: ${report.overallVerdict.label}   最低安全分 / Lowest score: ${report.overallScore}/100   发现问题 / Findings: ${report.totalFindings}`,
  );
  if (report.overallVerdict.key === 'SAFE') {
    lines.push('可以接入 / Safe to connect.');
  } else if (report.overallVerdict.key === 'CAUTION') {
    lines.push('先看上面的风险，修好再接；不确定就别接 / Review the risks above and fix them before connecting.');
  } else {
    lines.push('别接 / Do not connect — fix the critical issues first.');
  }
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// "Write a safe MCP config" checklist (mcp-guard check)
// ---------------------------------------------------------------------------

const CHECKLIST = [
  {
    title: '只从官方或你亲自审过的来源抄配置',
    detail: 'GitHub README、Discord 群、博客里的配置片段，先用 mcp-guard scan 扫一遍再接；不要直接粘贴进 Claude Desktop 就跑。',
  },
  {
    title: '包名钉死具体版本，绝不用 @latest',
    detail: '写 @modelcontextprotocol/server-filesystem@2025.3.28，不要写 @latest。上游被投毒时，@latest 会第一时间中招。',
  },
  {
    title: '核对包名拼写，提防仿冒包',
    detail: '官方包都在 @modelcontextprotocol 作用域下；只差一两个字母的包名很可能是 typosquat。',
  },
  {
    title: '密钥不要写进配置文件',
    detail: '用系统钥匙串、1Password 或 .env 文件传密钥；配置里只留占位符。已经写进去的密钥要立即轮换。',
  },
  {
    title: '不要用 curl | bash 这类“下载即执行”的写法',
    detail: '远程脚本先下载、读一遍、确认无害再手动执行；永远不要把它管道给 shell。',
  },
  {
    title: '不要用 bash -c / powershell -Command 做启动器',
    detail: '直接用 node / npx / uvx 启动 server；必须用 shell 时，把命令写进本地脚本文件并先审一遍。',
  },
  {
    title: '文件系统权限只给需要的目录',
    detail: '只给 server 需要的那一个项目目录；不要给 /、~、C:\\ 或整个用户主目录，更不要给 .ssh / .aws 这类放密钥的目录。',
  },
  {
    title: '远程 MCP 只接 https，不要接 http',
    detail: 'http 传输的内容和凭证都可能被中间人看到；能用本地 server 实现的，优先用本地的。',
  },
  {
    title: 'Docker 不要给特权、不要挂 docker.sock',
    detail: '去掉 --privileged、--network host 和 -v /:/host；绝不要把 /var/run/docker.sock 交给 server。',
  },
  {
    title: '去掉 -y 和 --allow-all 这类“放行一切”的开关',
    detail: 'npx -y 会不经确认下载运行包；--allow-all / --no-sandbox 等于告诉 server“什么都能干”。',
  },
  {
    title: '一个密钥只给一个服务，不要多处复用',
    detail: '每个服务用各自的密钥；泄露时影响面才可控。',
  },
  {
    title: '定期重扫：配置改了就再扫一遍',
    detail: '每次加新 server 或改参数后跑一次 mcp-guard scan；也可以把扫描放进 CI，低于 80 分就不让合并。',
  },
];

function formatChecklist() {
  const lines = ['写安全 MCP 配置的检查清单 / Safe MCP config checklist', '------------------------------------------------------------', ''];
  CHECKLIST.forEach((item, i) => {
    lines.push(`${i + 1}. ${item.title}`);
    lines.push(`   ${item.detail}`);
  });
  lines.push('');
  lines.push('扫完再接：mcp-guard scan <你的 mcp.json>');
  return lines.join('\n');
}

module.exports = {
  RULES,
  SEVERITY_POINTS,
  VERDICTS,
  verdictFor,
  normalizeServer,
  parseConfig,
  loadConfigFile,
  buildContext,
  scanServer,
  scoreFindings,
  scanConfig,
  formatServerReport,
  formatReport,
  CHECKLIST,
  formatChecklist,
};
