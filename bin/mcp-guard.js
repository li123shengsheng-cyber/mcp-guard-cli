#!/usr/bin/env node
'use strict';
/**
 * mcp-guard-cli — scan an MCP config before you connect it.
 * Usage:
 *   mcp-guard scan <config.json> [--json]
 *   mcp-guard check
 *   mcp-guard --help | --version
 * Exit codes: 0 safe / done, 1 caution or do-not-connect, 2 usage error.
 */

const { loadConfigFile, scanConfig, formatReport, formatChecklist } = require('../src/index');

const VERSION = '0.1.0';

function printHelp() {
  console.log(`mcp-guard-cli v${VERSION} — 接 MCP 之前先安检
Scan an MCP server config before you connect it.

用法 / Usage:
  mcp-guard scan <config.json> [--json]   扫描一份 MCP 配置（Claude Desktop / Claude Code 的 mcpServers 格式）
  mcp-guard check                          打印“写安全 MCP 配置”的检查清单
  mcp-guard --help                         显示帮助
  mcp-guard --version                      显示版本

结论 / Verdicts:
  ✅ 能接   80–100 分：可以接入
  ⚠️ 谨慎   50–79 分：先看风险，修好再接
  ❌ 别接   0–49 分：别接，先修严重问题

退出码 / Exit codes:
  0  能接 / 完成    1  谨慎或别接    2  用法错误

示例 / Examples:
  mcp-guard scan examples/safe.json
  mcp-guard scan examples/risky.json
  mcp-guard scan ~/.config/Claude/claude_desktop_config.json`);
}

function main(argv) {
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

  if (args[0] === 'scan') {
    const file = args[1];
    if (!file) {
      console.error('用法错误：请指定配置文件，例如 mcp-guard scan examples/safe.json');
      return 2;
    }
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
    return report.overallVerdict.key === 'SAFE' ? 0 : 1;
  }

  console.error(`未知命令：${args[0]}（用 mcp-guard --help 看用法）`);
  return 2;
}

process.exitCode = main(process.argv);
