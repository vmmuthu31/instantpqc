#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { scanProject } from '../src/scanner.js';
import { convertProject, rollbackProject } from '../src/converter.js';
import { generateCbom } from '../src/inventory.js';
import { toSarif } from '../src/sarif.js';
import { probeTlsEndpoint } from '../src/probe.js';
import { exportReport } from '../src/export.js';
import { loadPolicy, evaluatePolicy, DEFAULT_POLICY } from '../src/policy.js';
import { inspectX509Certificate } from '../src/x509.js';
import { runPqcBenchmark } from '../src/bench.js';
import { signArtifact, verifyArtifactSignature } from '../src/sign.js';
import { runSizePreflight } from '../src/preflight.js';
import { startDashboardServer, writeDashboardHtml } from '../src/ui.js';
import { PQC_ALGORITHMS } from '../src/rules.js';

const args = process.argv.slice(2);
const command = args[0] || 'help';

function hasFlag(flag) {
  return args.includes(flag);
}

function getFlagValue(flag, defaultValue) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith('--')) {
    return args[idx + 1];
  }
  return defaultValue;
}

function getTargetPath() {
  const valueFlags = new Set(['--mode', '--format', '--out', '--policy', '--verify-build', '--port']);
  const positional = args.slice(1).filter((a, i, arr) => {
    if (a.startsWith('--')) return false;
    if (i > 0 && valueFlags.has(arr[i - 1])) return false;
    return true;
  });
  return positional[0] || '.';
}

function printHelp() {
  console.log(`
Instant PQC v1.0.0 — Single-command Post-Quantum Cryptography converter

Usage:
  instant-pqc scan [path]                     Audit project (SAST + Mosca Risk + Score)
  instant-pqc inventory [path] [--write]      Generate NSA 3-Step CBOM (cbom.json)
  instant-pqc export [path] --format <fmt>    Export sarif, cbom, json, ndjson, csv, html, md
  instant-pqc convert [path] [options]        Convert app to NIST PQC / CNSA 2.0
  instant-pqc rollback [path]                 Restore files from .instant-pqc-backup/
  instant-pqc probe <host[:port]> [--fuzz]    DAST probe live TLS & anti-downgrade
  instant-pqc cert <file.pem|crt>             Inspect X.509 certificate PQC readiness
  instant-pqc bench                           Run NIST SP 1800-38 Vol. C benchmark
  instant-pqc sign <file>                     Sign artifact with PQC-agile manifest
  instant-pqc verify-sig <file>               Verify artifact signature manifest
  instant-pqc preflight [path]                Check SQL/ORM/Cookie sizes for PQC truncation
  instant-pqc ui [path] [--port 0] [--out f]  Launch interactive local PQC dashboard
  instant-pqc init-hooks [path]               Install git pre-commit PQC verification hook
  instant-pqc verify [path] [--policy <file>] Fail-closed PQC & Policy-as-Code gate
  instant-pqc algorithms                      List supported NIST PQC & CNSA 2.0 algorithms

Options:
  --mode <hybrid|strict|cnsa2>  hybrid (default), strict (ML-KEM-768), cnsa2 (NSA CNSA 2.0)
  --diff                        Generate unified instant-pqc.patch without editing files
  --format <fmt>                Export format: sarif|cbom|json|ndjson|csv|html|md
  --out <file>                  Write export output to file
  --policy <file>               Path to pqc-policy.yaml or .json
  --verify-build <cmd>          Run build/test command after convert; auto-rollback on fail
  --fuzz                        Test legacy TLS 1.2 classical downgrade acceptance
  --sarif                       Output SARIF 2.1.0 JSON (for scan command)
  --write                       Write cbom.json during inventory
  --dry-run                     Preview changes without modifying files
  --no-backup                   Skip creating .instant-pqc-backup/
  --json                        Output machine-readable JSON
  --version                     Show version
`);
}

if (hasFlag('--version') || command === 'version') {
  console.log('1.0.0');
  process.exit(0);
}

if (command === 'help' || hasFlag('--help') || hasFlag('-h')) {
  printHelp();
  process.exit(0);
}

if (command === 'algorithms') {
  if (hasFlag('--json')) {
    console.log(JSON.stringify(PQC_ALGORITHMS, null, 2));
  } else {
    console.log('Supported NIST Post-Quantum Cryptography Standards:\n');
    console.log(`  KEM (Hybrid):      ${PQC_ALGORITHMS.kem.hybrid.name} [${PQC_ALGORITHMS.kem.hybrid.fips}]`);
    console.log(`  KEM (Strict):      ${PQC_ALGORITHMS.kem.strict.name} [${PQC_ALGORITHMS.kem.strict.fips}]`);
    console.log(`  KEM (CNSA 2.0):    ${PQC_ALGORITHMS.kem.cnsa2.name} [${PQC_ALGORITHMS.kem.cnsa2.fips}]`);
    console.log(`  Signature (Hybrid):${PQC_ALGORITHMS.signature.hybrid.name} [${PQC_ALGORITHMS.signature.hybrid.fips}]`);
    console.log(`  Signature (Strict):${PQC_ALGORITHMS.signature.strict.name} [${PQC_ALGORITHMS.signature.strict.fips}]`);
    console.log(`  Signature (CNSA2): ${PQC_ALGORITHMS.signature.cnsa2.name} [${PQC_ALGORITHMS.signature.cnsa2.fips}]`);
    console.log(`  Firmware (CNSA2):  ${PQC_ALGORITHMS.signature.cnsa2.firmware}`);
    console.log(`  Stateless Sig:     ${PQC_ALGORITHMS.signature.stateless.name} [${PQC_ALGORITHMS.signature.stateless.fips}]`);
    console.log(`  Symmetric/Hash:    ${PQC_ALGORITHMS.symmetric.cipher} / ${PQC_ALGORITHMS.symmetric.hash} (CNSA2: ${PQC_ALGORITHMS.symmetric.cnsa2Hash})`);
  }
  process.exit(0);
}

const target = getTargetPath();

try {
  if (command === 'inventory') {
    const writeFile = hasFlag('--write');
    const cbom = generateCbom(target, { writeFile });
    if (hasFlag('--json')) {
      console.log(JSON.stringify(cbom, null, 2));
    } else {
      const s = cbom.nsaThreeStepAssessment;
      console.log(`\n[Instant PQC] NSA 3-Step Cryptographic Inventory (CBOM)`);
      console.log(`  Target: ${cbom.targetRoot}`);
      console.log(`  Step 1 (Inventory): ${s.step1_inventory.totalCryptoAssets} crypto assets across ${s.step1_inventory.filesScanned} files`);
      console.log(`  Step 2 (Risk):      CRITICAL=${s.step2_riskAssessment.critical}, HIGH=${s.step2_riskAssessment.high}, HNDL=${s.step2_riskAssessment.hndlExposedAssets}, Firmware/RoT=${s.step2_riskAssessment.firmwareAndRootOfTrustAssets}`);
      console.log(`  Step 3 (Triage):    ${s.step3_triagePriority}`);
      if (writeFile) console.log('  Wrote: cbom.json');
      console.log('');
    }
    process.exit(0);
  }

  if (command === 'preflight') {
    const res = runSizePreflight(target);
    if (hasFlag('--json')) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`\n[Instant PQC] Database & JWT Payload Size Preflight: ${res.root}`);
      console.log(`  Files scanned: ${res.filesScanned} | Warnings: ${res.totalWarnings}\n`);
      for (const w of res.warnings) {
        console.log(`  [${w.type}] ${w.file}:${w.line} (${w.configuredBytes}B < ${w.requiredBytes}B) — ${w.message}`);
      }
      if (res.totalWarnings === 0) console.log('  All inspected DB/ORM/Cookie fields are sized for PQC payloads.');
      console.log('');
    }
    process.exit(0);
  }

  if (command === 'ui') {
    const outFile = getFlagValue('--out', null);
    if (outFile) {
      writeDashboardHtml(target, outFile);
      console.log(`\n[Instant PQC] Interactive HTML Dashboard written to ${outFile}\n`);
      process.exit(0);
    }
    const port = Number(getFlagValue('--port', '4321'));
    const { url } = await startDashboardServer(target, port);
    console.log(`\n[Instant PQC] Interactive Dashboard running at ${url} (Ctrl+C to stop)\n`);
    await new Promise(() => {});
  }

  if (command === 'init-hooks') {
    const absTarget = path.resolve(target);
    const gitHooksDir = path.join(absTarget, '.git', 'hooks');
    fs.mkdirSync(gitHooksDir, { recursive: true });
    const hookPath = path.join(gitHooksDir, 'pre-commit');
    const script = [
      '#!/bin/sh',
      '# Auto-generated by Instant PQC',
      'npx instant-pqc verify .',
      ''
    ].join('\n');
    fs.writeFileSync(hookPath, script, { mode: 0o755 });
    console.log(`\n[Instant PQC] Installed git pre-commit hook at ${hookPath}\n`);
    process.exit(0);
  }

  if (command === 'cert') {
    const info = inspectX509Certificate(target);
    if (hasFlag('--json')) {
      console.log(JSON.stringify(info, null, 2));
    } else {
      console.log(`\n[Instant PQC] X.509 Certificate Inspection: ${info.file}`);
      console.log(`  Subject:    ${info.subject}`);
      console.log(`  Key Type:   ${info.keyType} (${info.keySizeOrCurve})`);
      console.log(`  Valid To:   ${info.validTo}`);
      console.log(`  Quantum Risk: ${info.quantumVulnerable ? 'VULNERABLE -> ' + info.recommendedPqc : 'PQC Ready'}\n`);
    }
    process.exit(0);
  }

  if (command === 'bench') {
    const res = runPqcBenchmark();
    if (hasFlag('--json')) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log('\n[Instant PQC] NIST SP 1800-38 Vol. C Benchmark & Payload Analysis');
      console.log(`  SHA3-256 (100x): ${res.hostBaseline.sha3_256_totalMs}ms | SHA-384 (100x): ${res.hostBaseline.sha384_totalMs}ms`);
      console.log(`  ML-KEM-768 ClientHello: ~${res.nistSp1800_38_PayloadImpact.mlKem768_ClientHelloApproxBytes}B | ML-DSA-65 Sig: ${res.nistSp1800_38_PayloadImpact.mlDsa65_SignatureBytes}B`);
      console.log(`  Note: ${res.nistSp1800_38_PayloadImpact.mtuFragmentationWarning}\n`);
    }
    process.exit(0);
  }

  if (command === 'sign') {
    const mode = getFlagValue('--mode', 'hybrid');
    const { sigPath, manifest } = signArtifact(target, { mode });
    if (hasFlag('--json')) {
      console.log(JSON.stringify({ sigPath, ...manifest }, null, 2));
    } else {
      console.log(`\n[Instant PQC] Signed ${manifest.file} (${manifest.pqcTargetAlgorithm})`);
      console.log(`  Manifest: ${sigPath}\n`);
    }
    process.exit(0);
  }

  if (command === 'verify-sig') {
    const res = verifyArtifactSignature(target);
    if (hasFlag('--json')) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.verified) {
      console.log(`\n[Instant PQC] SIGNATURE VERIFIED: ${res.file} (${res.pqcTargetAlgorithm})\n`);
    } else {
      console.error(`\n[Instant PQC] SIGNATURE VERIFICATION FAILED: ${res.file}\n`);
      process.exit(1);
    }
    process.exit(0);
  }

  if (command === 'export') {
    const format = getFlagValue('--format', 'json');
    const outFile = getFlagValue('--out', null);
    const output = exportReport(target, format);
    if (outFile) {
      fs.writeFileSync(outFile, output + '\n', 'utf8');
      console.log(`[Instant PQC] Exported ${format.toUpperCase()} report to ${outFile}`);
    } else {
      console.log(output);
    }
    process.exit(0);
  }

  if (command === 'probe') {
    const host = target === '.' ? 'cloudflare.com:443' : target;
    const fuzzDowngrade = hasFlag('--fuzz');
    const res = await probeTlsEndpoint(host, { fuzzDowngrade });
    if (hasFlag('--json')) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`\n[Instant PQC] Live TLS Probe: ${res.host}:${res.port}`);
      console.log(`  Protocol:      ${res.protocol}`);
      console.log(`  Cipher:        ${res.cipher}`);
      console.log(`  Key Exchange:  ${res.ephemeralKeyExchange}${res.ephemeralKeyBits ? ` (${res.ephemeralKeyBits} bits)` : ''}`);
      console.log(`  PQC Hybrid:    ${res.pqcHybridActive ? 'ACTIVE' : 'NOT DETECTED'} (${res.status})`);
      if (res.dastAntiDowngrade) {
        console.log(`  DAST Downgrade:${res.dastAntiDowngrade.antiDowngradeEnforced ? ' BLOCKED (Safe)' : ' ACCEPTED (TLS 1.2 Downgrade Possible)'}`);
      }
      console.log('');
    }
    process.exit(0);
  }

  if (command === 'rollback') {
    const res = rollbackProject(target);
    if (hasFlag('--json')) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`\n[Instant PQC] Rollback complete for ${res.root}`);
      console.log(`  Restored ${res.restoredFiles.length} file(s)\n`);
    }
    process.exit(0);
  }

  if (command === 'scan') {
    const result = scanProject(target);
    if (hasFlag('--sarif')) {
      console.log(JSON.stringify(toSarif(result), null, 2));
    } else if (hasFlag('--json')) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`\n[Instant PQC] Scan Results for: ${result.project.root}`);
      console.log(`  Quantum Readiness Score: ${result.summary.readinessScore}/100`);
      console.log(`  Mosca (X+Y > Z):         ${result.moscaRisk.moscaTheorem.X_plus_Y}y vs ${result.moscaRisk.moscaTheorem.Z_qDayHorizonYears}y (${result.moscaRisk.moscaTheorem.breached ? 'BREACHED' : 'OK'}) | HNDL: ${result.moscaRisk.hndlExposure.level} (${result.moscaRisk.hndlExposure.probabilityPercent}%)`);
      console.log(`  Languages: ${result.summary.languagesDetected.join(', ') || 'None'}`);
      console.log(`  Files scanned: ${result.summary.filesScanned} | Shadow-Crypto Lockfile Hits: ${result.summary.shadowCryptoCount}`);
      console.log(
        `  Findings: ${result.summary.totalFindings} (CRITICAL: ${result.summary.critical}, HIGH: ${result.summary.high}, MEDIUM: ${result.summary.medium})\n`
      );
      for (const f of result.findings) {
        console.log(`  [${f.severity}] ${f.relativePath}:${f.line} — ${f.currentAlgorithm} -> ${f.recommendedPqc}`);
      }
      if (result.findings.length === 0) {
        console.log('  No unmitigated quantum-vulnerable cryptography detected.');
      }
      console.log('');
    }
    process.exit(0);
  }

  if (command === 'convert' || command === 'upgrade') {
    const mode = getFlagValue('--mode', 'hybrid');
    const dryRun = hasFlag('--dry-run');
    const diffOnly = hasFlag('--diff');
    const noBackup = hasFlag('--no-backup');
    const verifyBuild = getFlagValue('--verify-build', null);
    const report = convertProject(target, { mode, dryRun, diffOnly, noBackup, verifyBuild });

    if (hasFlag('--json')) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`\n[Instant PQC] ${dryRun ? 'Dry-Run Preview' : diffOnly ? 'Unified Patch Generated (instant-pqc.patch)' : 'Conversion Complete'} (${mode} mode)`);
      console.log(`  Target: ${report.targetRoot}`);
      console.log(`  Languages: ${report.languagesDetected.join(', ') || 'None'}`);
      console.log(`  Manifests updated: ${report.manifestUpdates.length}`);
      for (const m of report.manifestUpdates) {
        console.log(`    + ${m.file}: ${m.addedDependency}`);
      }
      console.log(`  Adapters generated: ${report.adaptersGenerated.length}`);
      for (const a of report.adaptersGenerated) {
        console.log(`    + ${a}`);
      }
      console.log(`  Source files upgraded: ${report.fileChanges.length}`);
      for (const fc of report.fileChanges) {
        console.log(`    * ${fc.file} (${fc.changesCount} changes)`);
      }
      if (!dryRun && !diffOnly) {
        console.log('\n  Generated: pqc-migration-report.md, pqc-manifest.json');
      } else if (diffOnly) {
        console.log('\n  Generated: instant-pqc.patch (apply with: git apply instant-pqc.patch)');
      }
      console.log('');
    }
    process.exit(0);
  }

  if (command === 'verify') {
    const result = scanProject(target);
    const policyPath = getFlagValue('--policy', null);
    if (policyPath) {
      const policy = loadPolicy(policyPath);
      const evalRes = evaluatePolicy(result, policy);
      if (hasFlag('--json')) {
        console.log(JSON.stringify(evalRes, null, 2));
      } else if (evalRes.passed) {
        console.log(`\n[Instant PQC] POLICY PASSED (${policyPath}) for ${result.project.root}\n`);
      } else {
        console.error(`\n[Instant PQC] POLICY FAILED (${policyPath}):`);
        for (const v of evalRes.violations) console.error(`  - ${v}`);
        console.error('');
      }
      process.exit(evalRes.passed ? 0 : 1);
    }

    if (hasFlag('--json')) {
      console.log(JSON.stringify({ verified: result.summary.totalFindings === 0, ...result.summary }, null, 2));
    } else if (result.summary.totalFindings === 0) {
      console.log(`\n[Instant PQC] VERIFIED: ${result.project.root} has 0 unmitigated quantum vulnerabilities.\n`);
    } else {
      console.error(`\n[Instant PQC] VERIFY FAILED: ${result.summary.totalFindings} unmitigated findings remain.\n`);
      process.exit(1);
    }
    process.exit(0);
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  process.exit(1);
} catch (err) {
  console.error(`[Instant PQC] Error: ${err.message}`);
  process.exit(1);
}
