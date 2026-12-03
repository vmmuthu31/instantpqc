import { scanProject } from './scanner.js';
import { generateCbom } from './inventory.js';
import { toSarif } from './sarif.js';

function escapeCsv(val) {
  const s = String(val ?? '');
  if (s.includes(',') || s.includes('"') || s.includes('\n')) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function escapeHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Exports scan + Mosca risk + CBOM data into sarif, cbom, json, ndjson, csv, md, or html.
 */
export function exportReport(targetDir, format = 'json') {
  const fmt = format.toLowerCase();
  const scan = scanProject(targetDir);

  if (fmt === 'sarif') {
    return JSON.stringify(toSarif(scan), null, 2);
  }
  if (fmt === 'cbom') {
    return JSON.stringify(generateCbom(targetDir), null, 2);
  }
  if (fmt === 'json') {
    return JSON.stringify(scan, null, 2);
  }
  if (fmt === 'ndjson') {
    return scan.findings.map((f) => JSON.stringify(f)).join('\n');
  }
  if (fmt === 'csv') {
    const headers = ['severity', 'file', 'line', 'language', 'category', 'currentAlgorithm', 'recommendedPqc', 'fipsStandard'];
    const rows = scan.findings.map((f) =>
      headers.map((h) => escapeCsv(f[h])).join(',')
    );
    return [headers.join(','), ...rows].join('\n');
  }
  if (fmt === 'md' || fmt === 'markdown') {
    const m = scan.moscaRisk;
    return [
      '# Instant PQC Security & Compliance Report',
      '',
      `- **Target**: \`${scan.project.root}\``,
      `- **Quantum Readiness Score**: **${scan.summary.readinessScore}/100**`,
      `- **Mosca's Theorem ($X + Y > Z$)**: \`${m.moscaTheorem.X_dataShelfLifeYears} + ${m.moscaTheorem.Y_migrationTimeYears} = ${m.moscaTheorem.X_plus_Y}\` (Horizon \`${m.moscaTheorem.Z_qDayHorizonYears}y\`) — **${m.moscaTheorem.breached ? 'BREACHED' : 'WITHIN HORIZON'}**`,
      `- **HNDL Breach Probability**: **${m.hndlExposure.level} (${m.hndlExposure.probabilityPercent}%)**`,
      `- **Findings**: ${scan.summary.totalFindings} (CRITICAL: ${scan.summary.critical}, HIGH: ${scan.summary.high}, MEDIUM: ${scan.summary.medium})`,
      `- **Shadow Crypto Lockfile Hits**: ${scan.summary.shadowCryptoCount}`,
      '',
      '## Findings',
      '| Severity | File | Line | Current | Recommended PQC |',
      '| :--- | :--- | :--- | :--- | :--- |',
      ...scan.findings.map(
        (f) => `| ${f.severity} | \`${f.relativePath}\` | ${f.line} | ${f.currentAlgorithm} | ${f.recommendedPqc} |`
      ),
      ''
    ].join('\n');
  }
  if (fmt === 'html') {
    const m = scan.moscaRisk;
    const rows = scan.findings
      .map(
        (f) =>
          `<tr><td>${escapeHtml(f.severity)}</td><td><code>${escapeHtml(f.relativePath)}:${f.line}</code></td><td>${escapeHtml(f.currentAlgorithm)}</td><td>${escapeHtml(f.recommendedPqc)}</td></tr>`
      )
      .join('\n');
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Instant PQC Executive Report</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 2rem; color: #111; }
  .card { background: #f5f7fa; padding: 1rem 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; }
  table { width: 100%; border-collapse: collapse; }
  th, td { border: 1px solid #ddd; padding: 0.6rem; text-align: left; }
  th { background: #1e293b; color: #fff; }
</style>
</head>
<body>
  <h1>Instant PQC Security &amp; CNSA 2.0 Report</h1>
  <div class="card">
    <p><strong>Target:</strong> ${escapeHtml(scan.project.root)}</p>
    <p><strong>Quantum Readiness Score:</strong> ${scan.summary.readinessScore}/100</p>
    <p><strong>Mosca's Theorem (X+Y &gt; Z):</strong> ${m.moscaTheorem.X_plus_Y}y vs ${m.moscaTheorem.Z_qDayHorizonYears}y (${m.moscaTheorem.breached ? 'BREACHED' : 'OK'})</p>
    <p><strong>HNDL Exposure Probability:</strong> ${escapeHtml(m.hndlExposure.level)} (${m.hndlExposure.probabilityPercent}%)</p>
  </div>
  <table>
    <thead><tr><th>Severity</th><th>Location</th><th>Current</th><th>Recommended PQC</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>
</body>
</html>`;
  }

  throw new Error(`Unsupported export format: ${format}`);
}
