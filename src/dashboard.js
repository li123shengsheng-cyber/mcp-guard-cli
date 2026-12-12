'use strict';
/**
 * Render the Terminal 3 adoption dashboard as one standalone HTML file.
 * Data source: the local T3N metering ledger (src/t3n.js). No external
 * assets, no scripts — safe to open from disk or attach to a submission.
 */

function esc(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtCredits(n) {
  return Number(n).toLocaleString('en-US', { maximumFractionDigits: 6 });
}

function renderDashboard(summary, entries, generatedAt) {
  const didRows = summary.perDid
    .map(
      (r) => `<tr>
        <td class="mono">${esc(r.did)}</td>
        <td>${esc(r.mode)}</td>
        <td class="num">${r.scans}</td>
        <td class="num">${r.anchored}</td>
        <td class="num">${fmtCredits(r.creditsMeasured)}</td>
        <td class="num">${fmtCredits(r.creditsEstimated)}</td>
      </tr>`,
    )
    .join('\n');

  const recent = entries
    .slice(-25)
    .reverse()
    .map(
      (e) => `<tr>
        <td class="mono">${esc(e.ts)}</td>
        <td class="mono">${esc(e.actorDid)}</td>
        <td>${esc(e.mode)}${e.anchored ? ' · anchored' : ''}</td>
        <td>${esc(e.verdict)}</td>
        <td class="num">${e.score}</td>
        <td class="num">${e.servers}</td>
        <td class="num">${e.findings}</td>
        <td class="num">${fmtCredits(e.credits)} (${esc(e.creditsSource)})</td>
        <td class="mono">${esc(String(e.receiptHash).slice(0, 12))}…</td>
      </tr>`,
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>mcp-guard-cli × Terminal 3 — Adoption Dashboard</title>
<style>
  body { font-family: -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; margin: 2rem auto; max-width: 1080px; padding: 0 1rem; color: #1a1a2e; background: #f7f7fa; }
  h1 { font-size: 1.5rem; margin-bottom: .25rem; }
  .sub { color: #555; margin-bottom: 1.5rem; }
  .cards { display: flex; flex-wrap: wrap; gap: 1rem; margin-bottom: 1.5rem; }
  .card { background: #fff; border: 1px solid #e2e2ea; border-radius: 10px; padding: 1rem 1.25rem; min-width: 150px; flex: 1; }
  .card .v { font-size: 1.7rem; font-weight: 700; }
  .card .k { color: #666; font-size: .85rem; margin-top: .25rem; }
  table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e2ea; border-radius: 10px; overflow: hidden; margin-bottom: 1.5rem; }
  th, td { padding: .5rem .6rem; border-bottom: 1px solid #eee; text-align: left; font-size: .85rem; }
  th { background: #f0f0f5; }
  td.num, th.num { text-align: right; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .78rem; word-break: break-all; }
  .note { background: #fff8e1; border: 1px solid #ffe082; border-radius: 10px; padding: .9rem 1.1rem; font-size: .88rem; margin-bottom: 1.5rem; }
  h2 { font-size: 1.1rem; margin: 1.4rem 0 .6rem; }
</style>
</head>
<body>
<h1>mcp-guard-cli × Terminal 3 — Adoption Dashboard</h1>
<div class="sub">User adoption evidence for the Terminal 3 Build+Scale Agent Micro Grant. Generated ${esc(generatedAt)} from the tool's local metering ledger. Window: ${esc(summary.firstScanAt || '—')} → ${esc(summary.lastScanAt || '—')}.</div>

<div class="cards">
  <div class="card"><div class="v">${summary.uniqueDids}</div><div class="k">Unique DIDs (actors)</div></div>
  <div class="card"><div class="v">${summary.totalScans}</div><div class="k">Total scans (metered calls)</div></div>
  <div class="card"><div class="v">${summary.anchoredScans}</div><div class="k">Scans anchored on T3N</div></div>
  <div class="card"><div class="v">${fmtCredits(summary.creditsMeasured)}</div><div class="k">Credits consumed — measured on T3N (balance delta)</div></div>
  <div class="card"><div class="v">${fmtCredits(summary.creditsEstimated)}</div><div class="k">Credits — local-mode estimate</div></div>
</div>

<div class="note"><strong>How to read this:</strong> every <span class="mono">mcp-guard scan</span> is one metered call.
In <strong>live</strong> mode the scan runs under the user's real <span class="mono">did:t3n</span> identity and its
privacy-preserving receipt (hash only — configs and secrets never leave the machine) is written to the user's
private Terminal 3 tenant KV map; the credits shown are the <em>measured</em> balance delta of that DID.
In <strong>local</strong> mode (no T3N key yet) the actor is a stable per-install pseudonymous id
(<span class="mono">did:local:…</span>) and credits are an estimate from the documented model
(1 base + 0.25/server + 0.1/finding). The two are always reported separately — never blended.</div>

<h2>Per-DID adoption</h2>
<table>
<tr><th>DID</th><th>Mode</th><th class="num">Scans</th><th class="num">Anchored</th><th class="num">Credits (measured)</th><th class="num">Credits (estimated)</th></tr>
${didRows || '<tr><td colspan="6">No scans recorded yet.</td></tr>'}
</table>

<h2>Recent metered scans</h2>
<table>
<tr><th>Time (UTC)</th><th>Actor DID</th><th>Mode</th><th>Verdict</th><th class="num">Score</th><th class="num">Servers</th><th class="num">Findings</th><th class="num">Credits</th><th>Receipt (SHA-256)</th></tr>
${recent || '<tr><td colspan="9">No scans recorded yet.</td></tr>'}
</table>
</body>
</html>
`;
}

module.exports = { renderDashboard };
