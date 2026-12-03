import fs from 'node:fs';
import path from 'node:path';
import {
  DETECTION_RULES,
  LANGUAGE_EXTENSIONS,
  MANIFEST_FILES,
  LOCKFILE_FILES,
  SHADOW_CRYPTO_PACKAGES
} from './rules.js';
import { evaluateMoscaRisk } from './risk.js';

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'target',
  '.venv',
  'venv',
  '__pycache__',
  '.instant-pqc-backup'
]);

const GENERATED_ADAPTER_FILES = new Set([
  'instant_pqc_adapter.js',
  'instant_pqc_adapter.ts',
  'instant_pqc_adapter.py',
  'instant_pqc_adapter.go',
  'instant_pqc_adapter.rs',
  'InstantPqcAdapter.java',
  'instant_pqc_adapter.hpp'
]);

/**
 * Recursively collects source files and package manifests in targetDir.
 */
export function discoverProject(targetDir) {
  const absRoot = path.resolve(targetDir);
  if (!fs.existsSync(absRoot)) {
    throw new Error(`Target path does not exist: ${absRoot}`);
  }

  const files = [];
  const manifests = [];
  const lockfiles = [];
  const languages = new Set();

  function walk(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        if (LOCKFILE_FILES.has(entry.name)) {
          lockfiles.push({
            path: fullPath,
            relativePath: path.relative(absRoot, fullPath),
            name: entry.name
          });
        }
        if (MANIFEST_FILES[entry.name]) {
          manifests.push({
            path: fullPath,
            relativePath: path.relative(absRoot, fullPath),
            name: entry.name,
            language: MANIFEST_FILES[entry.name]
          });
          languages.add(MANIFEST_FILES[entry.name]);
        }

        if (GENERATED_ADAPTER_FILES.has(entry.name)) continue;

        const ext = path.extname(entry.name).toLowerCase();
        const lang = LANGUAGE_EXTENSIONS[ext];
        if (lang) {
          files.push({
            path: fullPath,
            relativePath: path.relative(absRoot, fullPath),
            language: lang
          });
          languages.add(lang);
        }
      }
    }
  }

  const stat = fs.statSync(absRoot);
  if (stat.isFile()) {
    const ext = path.extname(absRoot).toLowerCase();
    const lang = LANGUAGE_EXTENSIONS[ext];
    if (lang) {
      files.push({ path: absRoot, relativePath: path.basename(absRoot), language: lang });
      languages.add(lang);
    }
  } else {
    walk(absRoot);
  }

  return {
    root: absRoot,
    languages: Array.from(languages),
    manifests,
    lockfiles,
    files
  };
}

/**
 * Scans a project directory for quantum-vulnerable cryptographic usages.
 */
export function scanProject(targetDir) {
  const project = discoverProject(targetDir);
  const findings = [];

  for (const file of project.files) {
    const content = fs.readFileSync(file.path, 'utf8');
    const lines = content.split(/\r?\n/);

    const applicableRules = DETECTION_RULES.filter((r) =>
      r.languages.includes(file.language)
    );

    for (let idx = 0; idx < lines.length; idx++) {
      const lineText = lines[idx];
      // Skip lines already mitigated by Instant PQC
      if (
        lineText.includes('[Instant-PQC]') ||
        lineText.includes('Instant-PQC-Verified') ||
        lineText.includes('X25519MLKEM768')
      ) {
        continue;
      }

      for (const rule of applicableRules) {
        rule.pattern.lastIndex = 0;
        const match = rule.pattern.exec(lineText);
        if (match) {
          findings.push({
            ruleId: rule.id,
            file: file.path,
            relativePath: file.relativePath,
            line: idx + 1,
            language: file.language,
            category: rule.category,
            severity: rule.severity,
            matchedText: match[0],
            linePreview: lineText.trim(),
            currentAlgorithm: rule.currentAlgorithm,
            recommendedPqc: rule.recommendedPqc,
            fipsStandard: rule.fipsStandard,
            description: rule.description
          });
        }
      }
    }
  }

  // Scan lockfiles for transitive "shadow crypto" dependencies
  const shadowCrypto = [];
  for (const lf of project.lockfiles) {
    const lfText = fs.readFileSync(lf.path, 'utf8');
    for (const pkg of SHADOW_CRYPTO_PACKAGES) {
      const pkgRegex = new RegExp(`["']${pkg.name}["']|\\b${pkg.name}\\b`, 'i');
      if (pkgRegex.test(lfText)) {
        shadowCrypto.push({
          lockfile: lf.relativePath,
          package: pkg.name,
          algorithm: pkg.algorithm,
          recommendedPqc: pkg.recommendedPqc
        });
      }
    }
  }

  const critical = findings.filter((f) => f.severity === 'CRITICAL').length;
  const high = findings.filter((f) => f.severity === 'HIGH').length;
  const medium = findings.filter((f) => f.severity === 'MEDIUM').length;
  const penalty = critical * 20 + high * 10 + medium * 5 + shadowCrypto.length * 5;
  const readinessScore = Math.max(0, 100 - penalty);

  const summary = {
    totalFindings: findings.length,
    critical,
    high,
    medium,
    shadowCryptoCount: shadowCrypto.length,
    readinessScore,
    languagesDetected: project.languages,
    filesScanned: project.files.length,
    manifestsFound: project.manifests.map((m) => m.relativePath)
  };

  const result = {
    project,
    findings,
    shadowCrypto,
    summary
  };
  result.moscaRisk = evaluateMoscaRisk(result);
  return result;
}
