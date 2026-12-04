import http from 'node:http';
import fs from 'node:fs';
import { scanProject } from './scanner.js';
import { generateCbom } from './inventory.js';
import { runSizePreflight } from './preflight.js';
import { convertProject } from './converter.js';

export function collectDashboardData(targetDir) {
  const scan = scanProject(targetDir);
  const cbom = generateCbom(targetDir);
  const preflight = runSizePreflight(targetDir);
  const dryConvert = convertProject(targetDir, { dryRun: true, mode: 'hybrid' });

  return {
    generatedAt: new Date().toISOString(),
    scan,
    cbom,
    preflight,
    diffs: dryConvert.fileDiffs || []
  };
}

export function buildDashboardHtml(data) {
  const safeJson = JSON.stringify(data).replace(/</g, '\\u003c');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Instant PQC — Interactive Security Dashboard</title>
<style>
  :root { --bg: #0b1020; --card: #131a30; --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --danger: #f87171; --warn: #fbbf24; --ok: #34d399; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }
  h1, h2 { margin-top: 0; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px; margin-bottom: 24px; }
  .card { background: var(--card); border: 1px solid #1e293b; border-radius: 10px; padding: 18px; }
  .metric { font-size: 2rem; font-weight: 700; color: var(--accent); }
  .badge { display: inline-block; padding: 3px 8px; border-radius: 6px; font-size: 0.78rem; font-weight: 600; }
  .CRITICAL { background: rgba(248,113,113,.15); color: var(--danger); }
  .HIGH { background: rgba(251,191,36,.15); color: var(--warn); }
  .MEDIUM { background: rgba(56,189,248,.15); color: var(--accent); }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.9rem; }
  th, td { border-bottom: 1px solid #1e293b; padding: 10px; text-align: left; }
  .diff-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 8px; }
  pre { background: #070b16; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 0.82rem; line-height: 1.45; border: 1px solid #1e293b; }
  .bar-bg { background: #1e293b; height: 14px; border-radius: 7px; overflow: hidden; margin-top: 8px; }
  .bar-fill { height: 100%; background: linear-gradient(90deg, var(--ok), var(--warn), var(--danger)); }
  select { background: #1e293b; color: var(--text); border: 1px solid #334155; padding: 6px 10px; border-radius: 6px; }
</style>
</head>
<body>
  <h1>Instant PQC — Security &amp; Crypto-Agility Dashboard</h1>
  <p id="target" style="color: var(--muted)"></p>

  <div class="grid">
    <div class="card"><div>Quantum Readiness Score</div><div id="score" class="metric">-</div></div>
    <div class="card"><div>Mosca's Theorem (X+Y vs Z)</div><div id="mosca" class="metric">-</div><div class="bar-bg"><div id="mosca-bar" class="bar-fill"></div></div></div>
    <div class="card"><div>HNDL Breach Probability</div><div id="hndl" class="metric">-</div></div>
    <div class="card"><div>DB / JWT Size Preflight</div><div id="preflight-count" class="metric">-</div></div>
  </div>

  <div class="card" style="margin-bottom:24px;">
    <div style="display:flex;justify-content:space-between;align-items:center;">
      <h2>Findings &amp; CBOM Assets</h2>
      <select id="sev-filter"><option value="ALL">All Severities</option><option value="CRITICAL">CRITICAL</option><option value="HIGH">HIGH</option><option value="MEDIUM">MEDIUM</option></select>
    </div>
    <table><thead><tr><th>Severity</th><th>File</th><th>Current Primitive</th><th>Recommended PQC</th></tr></thead><tbody id="findings-body"></tbody></table>
  </div>

  <div class="card" style="margin-bottom:24px;">
    <h2>DB &amp; JWT Payload Size Preflight</h2>
    <table><thead><tr><th>Type</th><th>Location</th><th>Configured</th><th>Required</th><th>Guidance</th></tr></thead><tbody id="preflight-body"></tbody></table>
  </div>

  <div class="card">
    <h2>Side-by-Side Conversion Diffs (Dry-Run Preview)</h2>
    <div id="diffs-container"></div>
  </div>

<script>
const DATA = ${safeJson};
const { scan, preflight, diffs } = DATA;
document.getElementById('target').textContent = 'Target: ' + scan.project.root + ' | Generated: ' + DATA.generatedAt;
document.getElementById('score').textContent = scan.summary.readinessScore + ' / 100';
const m = scan.moscaRisk.moscaTheorem;
document.getElementById('mosca').textContent = m.X_plus_Y + 'y / ' + m.Z_qDayHorizonYears + 'y';
document.getElementById('mosca-bar').style.width = Math.min(100, Math.round((m.X_plus_Y / Math.max(1, m.Z_qDayHorizonYears)) * 75)) + '%';
document.getElementById('hndl').textContent = scan.moscaRisk.hndlExposure.level + ' (' + scan.moscaRisk.hndlExposure.probabilityPercent + '%)';
document.getElementById('preflight-count').textContent = preflight.totalWarnings + ' warnings';

function renderFindings(sev) {
  const tbody = document.getElementById('findings-body');
  tbody.innerHTML = '';
  for (const f of scan.findings) {
    if (sev !== 'ALL' && f.severity !== sev) continue;
    const tr = document.createElement('tr');
    tr.innerHTML = '<td><span class="badge ' + f.severity + '">' + f.severity + '</span></td><td><code>' + f.relativePath + ':' + f.line + '</code></td><td>' + f.currentAlgorithm + '</td><td>' + f.recommendedPqc + '</td>';
    tbody.appendChild(tr);
  }
}
document.getElementById('sev-filter').addEventListener('change', (e) => renderFindings(e.target.value));
renderFindings('ALL');

const pBody = document.getElementById('preflight-body');
for (const w of preflight.warnings) {
  const tr = document.createElement('tr');
  tr.innerHTML = '<td>' + w.type + '</td><td><code>' + w.file + ':' + w.line + '</code></td><td>' + w.configuredBytes + 'B</td><td>' + w.requiredBytes + 'B</td><td>' + w.message + '</td>';
  pBody.appendChild(tr);
}

const dCont = document.getElementById('diffs-container');
if (!diffs.length) {
  dCont.innerHTML = '<p style="color:var(--muted)">No pending source conversions.</p>';
}
for (const d of diffs) {
  const wrap = document.createElement('div');
  wrap.style.marginBottom = '18px';
  const title = document.createElement('h3');
  title.textContent = d.file + ' (' + d.language + ')';
  const grid = document.createElement('div');
  grid.className = 'diff-grid';
  const pre1 = document.createElement('pre');
  pre1.textContent = d.before;
  const pre2 = document.createElement('pre');
  pre2.textContent = d.after;
  grid.appendChild(pre1);
  grid.appendChild(pre2);
  wrap.appendChild(title);
  wrap.appendChild(grid);
  dCont.appendChild(wrap);
}
</script>
</body>
</html>`;
}

export function startDashboardServer(targetDir, port = 0) {
  const data = collectDashboardData(targetDir);
  const html = buildDashboardHtml(data);

  const server = http.createServer((req, res) => {
    if (req.url === '/api/report') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(data, null, 2));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(html);
  });

  return new Promise((resolve) => {
    server.listen(port, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        url: `http://127.0.0.1:${addr.port}`,
        data
      });
    });
  });
}

export function writeDashboardHtml(targetDir, outPath) {
  const data = collectDashboardData(targetDir);
  const html = buildDashboardHtml(data);
  fs.writeFileSync(outPath, html, 'utf8');
  return outPath;
}
