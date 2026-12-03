/**
 * Quantum Risk & Probability Modeling Engine
 * Implements Mosca's Theorem (X + Y > Z) and Shor/Grover threat weighting.
 */

export function evaluateMoscaRisk(scanResult, options = {}) {
  const dataShelfLifeYears = Number(options.shelfLife ?? 10); // X: confidentiality horizon
  const qDayHorizonYears = Number(options.qDayHorizon ?? 8);   // Z: Q-Day / CNSA 2.0 horizon

  const { critical = 0, high = 0, medium = 0, filesScanned = 0 } = scanResult.summary || {};

  // Y: estimated migration effort in years based on findings & codebase size
  const estimatedMigrationYears = Number(
    Math.min(5, Math.max(0.25, critical * 0.35 + high * 0.2 + medium * 0.05 + filesScanned * 0.02)).toFixed(2)
  );

  const moscaTotal = Number((dataShelfLifeYears + estimatedMigrationYears).toFixed(2));
  const moscaBreached = moscaTotal > qDayHorizonYears && (critical > 0 || high > 0);

  const hasHndl = scanResult.findings.some((f) => f.category === 'kem' || f.category === 'tls');
  const hasFirmware = scanResult.findings.some((f) => f.category === 'firmware');

  let hndlProbability = 'LOW';
  let hndlProbabilityPct = 10;

  if (hasFirmware || (moscaBreached && critical > 0)) {
    hndlProbability = 'CRITICAL';
    hndlProbabilityPct = 92;
  } else if (hasHndl && moscaBreached) {
    hndlProbability = 'HIGH';
    hndlProbabilityPct = 78;
  } else if (high > 0 || medium > 0) {
    hndlProbability = 'ELEVATED';
    hndlProbabilityPct = 45;
  } else if (scanResult.findings.length === 0) {
    hndlProbability = 'MINIMAL';
    hndlProbabilityPct = 2;
  }

  return {
    moscaTheorem: {
      X_dataShelfLifeYears: dataShelfLifeYears,
      Y_migrationTimeYears: estimatedMigrationYears,
      Z_qDayHorizonYears: qDayHorizonYears,
      X_plus_Y: moscaTotal,
      breached: moscaBreached
    },
    hndlExposure: {
      level: hndlProbability,
      probabilityPercent: hndlProbabilityPct,
      firmwareRootOfTrustRisk: hasFirmware
    },
    algorithmThreatModel: {
      shorVulnerableCount: scanResult.findings.filter((f) =>
        ['kem', 'signature', 'tls', 'firmware'].includes(f.category)
      ).length,
      groverImpactedCount: scanResult.findings.filter((f) =>
        ['symmetric', 'hash'].includes(f.category)
      ).length
    }
  };
}
