#!/usr/bin/env node
'use strict';
/**
 * mcp-guard-cli — scan an MCP config before you connect it.
 * Usage:
 *   mcp-guard scan <config.json> [--json] [--no-t3n]
 *   mcp-guard check
 *   mcp-guard t3n status | t3n dashboard [--out <file>]
 *   mcp-guard --help | --version
 * Exit codes: 0 safe / done, 1 caution or do-not-connect, 2 usage error.
 *
 * Terminal 3 metering: every scan is recorded in a local metering ledger
 * (and anchored on T3N when a T3N_API_KEY is configured). See src/t3n.js.
 * Disable with --no-t3n or MCP_GUARD_T3N=off. The metering note goes to
 * stderr so stdout (and --json output) stays exactly as before.
 */

const fs = require('node:fs');
const path = require('node:path');
const { loadConfigFile, scanConfig, formatReport, formatChecklist } = require('../src/index');
const t3n = require('../src/t3n');
const { renderDashboard } = require('../src/dashboard');

const VERSION = '0.2.0';

function printHelp() {
  console.log(`mcp-guard-cli v${VERSION} — 接 MCP 之前先安检
Scan an MCP server config before you connect it.

用法 / Usage:
  mcp-guard scan <config.json> [--json] [--no-t3n]   扫描一份 MCP 配置（Claude Desktop / Claude Code 的 mcpServers 格式）
  mcp-guard check                          打印“写安全 MCP 配置”的检查清单
  mcp-guard t3n status                     查看 Terminal 3 计量状态（身份、台账汇总）
  mcp-guard t3n dashboard [--out <file>]   生成采用数据看板 HTML（默认写到 ~/.mcp-guard/dashboard.html）
  mcp-guard --help                         显示帮助
  mcp-guard --version                      显示版本

结论 / Verdicts:
  ✅ 能接   80–100 分：可以接入
  ⚠️ 谨慎   50–79 分：先看风险，修好再接
  ❌ 别接   0–49 分：别接，先修严重问题

退出码 / Exit codes:
  0  能接 / 完成    1  谨慎或别接    2  用法错误

Terminal 3 计量 / metering:
  每次 scan 会往本地台账记一笔（~/.mcp-guard/t3n-ledger.jsonl）；
  设了 T3N_API_KEY 时，扫描收据（只有哈希，不含配置原文）会锚定到你的
  T3N 租户存储，按你的 did:t3n 身份计量。用 --no-t3n 或
  MCP_GUARD_T3N=off 关闭。

示例 / Examples:
  mcp-guard scan examples/safe.json
  mcp-guard scan examples/risky.json
  mcp-guard scan ~/.config/Claude/claude_desktop_config.json`);
}

async function runScan(file, args) {
  const asJson = args.includes('--json');
  let servers;
  try {
    servers = loadConfigFile(file);
  } catch (err) {
    console.error(`扫描失败：${err.message}`);
    return 2;
  }
  const report = scanConfig(servers);
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatReport(report));
  }

  if (!args.includes('--no-t3n')) {
    try {
      const integration = t3n.createIntegration();
      const entry = await integration.recordScan(report, { toolVersion: VERSION });
      if (entry) {
        console.error(
          entry.mode === 'live'
            ? `[t3n] scan metered on Terminal 3 as ${entry.actorDid} · credits ${entry.credits} (${entry.creditsSource}) · receipt ${entry.receiptHash.slice(0, 12)}… anchored`
            : `[t3n] scan metered locally as ${entry.actorDid} · credits ${entry.credits} (estimated, not anchored — set T3N_API_KEY to anchor on Terminal 3)`,
        );
      }
    } catch {
      /* metering must never break or fail a scan */
    }
  }
  return report.overallVerdict.key === 'SAFE' ? 0 : 1;
}

function runT3n(args) {
  const integration = t3n.createIntegration();
  const sub = args[1];

  if (sub === 'status') {
    const summary = integration.summarize();
    console.log('Terminal 3 计量状态 / metering status');
    console.log('----------------------------------------');
    console.log(`模式 / Mode: ${integration.disabled ? 'off (MCP_GUARD_T3N=off)' : integration.hasKey ? 'live-ready (T3N_API_KEY 已设置)' : 'local (未设置 T3N_API_KEY)'}`);
    console.log(`数据目录 / Data dir: ${integration.homeDir}`);
    console.log(`独立 DID 数 / Unique DIDs: ${summary.uniqueDids}`);
    console.log(`扫描总数 / Total scans: ${summary.totalScans}（已锚定 anchored: ${summary.anchoredScans}）`);
    console.log(`Credits（实测 measured）: ${summary.creditsMeasured}`);
    console.log(`Credits（本地估算 estimated）: ${summary.creditsEstimated}`);
    return 0;
  }

  if (sub === 'dashboard') {
    const outIdx = args.indexOf('--out');
    const outFile =
      outIdx >= 0 && args[outIdx + 1]
        ? args[outIdx + 1]
        : path.join(integration.homeDir, 'dashboard.html');
    const entries = integration.readLedger();
    const summary = integration.summarize();
    const html = renderDashboard(summary, entries, new Date().toISOString());
    fs.mkdirSync(path.dirname(outFile), { recursive: true });
    fs.writeFileSync(outFile, html);
    console.log(`看板已生成 / Dashboard written: ${outFile}`);
    return 0;
  }

  console.error('用法：mcp-guard t3n status | mcp-guard t3n dashboard [--out <file>]');
  return 2;
}

async function main(argv) {
  const args = argv.slice(2);

  if (args.length === 0 || args[0] === '--help' || args[0] === '-h') {
    printHelp();
    return 0;
  }
  if (args[0] === '--version' || args[0] === '-v') {
    console.log(`mcp-guard-cli v${VERSION}`);
    return 0;
  }

  if (args[0] === 'check') {
    console.log(formatChecklist());
    return 0;
  }

  if (args[0] === 't3n') {
    return runT3n(args);
  }

  if (args[0] === 'scan') {
    const file = args[1];
    if (!file) {
      console.error('用法错误：请指定配置文件，例如 mcp-guard scan examples/safe.json');
      return 2;
    }
    return runScan(file, args);
  }

  console.error(`未知命令：${args[0]}（用 mcp-guard --help 看用法）`);
  return 2;
}

main(process.argv).then(
  (code) => {
    process.exitCode = code;
  },
  (err) => {
    console.error(err && err.message ? err.message : err);
    process.exitCode = 2;
  },
);
