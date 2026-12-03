import fs from 'node:fs';
import path from 'node:path';
import { scanProject } from './scanner.js';

/**
 * Generates a Cryptographic Bill of Materials (CBOM) aligned with
 * NSA's 3-Step PQC Transition Guidance (Inventory -> Assess Risk -> Triage).
 */
export function generateCbom(targetDir, options = {}) {
  const { writeFile = false } = options;
  const scanResult = scanProject(targetDir);
  const rootDir = scanResult.project.root;

  const cryptoAssets = scanResult.findings.map((f, index) => {
    const isHndl = f.category === 'kem' || f.category === 'tls';
    const isFirmware = f.category === 'firmware';
    return {
      id: `cbom-asset-${index + 1}`,
      file: f.relativePath,
      line: f.line,
      language: f.language,
      category: f.category,
      primitive: f.currentAlgorithm,
      severity: f.severity,
      hndlExposure: isHndl ? 'HIGH (Harvest-Now-Decrypt-Later)' : 'MODERATE',
      firmwareRootOfTrust: isFirmware,
      cnsa2Target: isFirmware
        ? 'LMS / XMSS (SP 800-208) or ML-DSA-87'
        : f.category === 'kem' || f.category === 'tls'
        ? 'ML-KEM-1024 (FIPS 203)'
        : f.category === 'signature'
        ? 'ML-DSA-87 (FIPS 204)'
        : f.category === 'symmetric'
        ? 'AES-256-GCM'
        : 'SHA-384 / SHA-512',
      recommendedPqc: f.recommendedPqc
    };
  });

  const firmwareRisks = cryptoAssets.filter((a) => a.firmwareRootOfTrust).length;
  const hndlRisks = cryptoAssets.filter((a) => a.hndlExposure.startsWith('HIGH')).length;

  const cbom = {
    bomFormat: 'CycloneDX-CBOM-Lite',
    specVersion: '1.6',
    generatedBy: 'Instant PQC v1.0.0',
    timestamp: new Date().toISOString(),
    targetRoot: rootDir,
    nsaThreeStepAssessment: {
      step1_inventory: {
        languagesDetected: scanResult.project.languages,
        manifests: scanResult.summary.manifestsFound,
        filesScanned: scanResult.summary.filesScanned,
        totalCryptoAssets: cryptoAssets.length
      },
      step2_riskAssessment: {
        critical: scanResult.summary.critical,
        high: scanResult.summary.high,
        medium: scanResult.summary.medium,
        hndlExposedAssets: hndlRisks,
        firmwareAndRootOfTrustAssets: firmwareRisks
      },
      step3_triagePriority:
        firmwareRisks > 0
          ? 'P0: Firmware/Root-of-Trust -> P1: HNDL Key Exchange/TLS -> P2: Signatures & Symmetric'
          : hndlRisks > 0
          ? 'P1: HNDL Key Exchange/TLS -> P2: Signatures & Symmetric'
          : cryptoAssets.length > 0
          ? 'P2: Symmetric & Hashing Hardening'
          : 'CNSA 2.0 / PQC Ready (0 unmitigated findings)'
    },
    components: cryptoAssets
  };

  if (writeFile) {
    fs.writeFileSync(
      path.join(rootDir, 'cbom.json'),
      JSON.stringify(cbom, null, 2) + '\n',
      'utf8'
    );
  }

  return cbom;
}
