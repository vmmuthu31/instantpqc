import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_POLICY = {
  min_readiness_score: 80,
  max_critical: 0,
  max_high: 0,
  allow_mosca_breach: false,
  allow_shadow_crypto: false
};

/**
 * Parses a pqc-policy.yaml (or .json) file with zero external dependencies.
 */
export function loadPolicy(policyPath) {
  const abs = path.resolve(policyPath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Policy file not found: ${abs}`);
  }
  const raw = fs.readFileSync(abs, 'utf8').trim();
  if (abs.endsWith('.json')) {
    return { ...DEFAULT_POLICY, ...JSON.parse(raw) };
  }

  const parsed = { ...DEFAULT_POLICY };
  for (const line of raw.split(/\r?\n/)) {
    const clean = line.replace(/#.*$/, '').trim();
    if (!clean || !clean.includes(':')) continue;
    const [k, ...rest] = clean.split(':');
    const key = k.trim();
    const val = rest.join(':').trim();
    if (val === 'true') parsed[key] = true;
    else if (val === 'false') parsed[key] = false;
    else if (!Number.isNaN(Number(val)) && val !== '') parsed[key] = Number(val);
    else parsed[key] = val.replace(/^['"]|['"]$/g, '');
  }
  return parsed;
}

/**
 * Evaluates scan results against a PQC policy (fail-closed CI/CD gate).
 */
export function evaluatePolicy(scanResult, policy = DEFAULT_POLICY) {
  const violations = [];
  const s = scanResult.summary;

  if (s.readinessScore < policy.min_readiness_score) {
    violations.push(
      `Readiness score ${s.readinessScore}/100 is below policy minimum ${policy.min_readiness_score}`
    );
  }
  if (s.critical > policy.max_critical) {
    violations.push(`CRITICAL findings (${s.critical}) exceed max_critical (${policy.max_critical})`);
  }
  if (s.high > policy.max_high) {
    violations.push(`HIGH findings (${s.high}) exceed max_high (${policy.max_high})`);
  }
  if (!policy.allow_mosca_breach && scanResult.moscaRisk?.moscaTheorem?.breached) {
    violations.push(
      `Mosca's Theorem breached (X+Y=${scanResult.moscaRisk.moscaTheorem.X_plus_Y}y > Z=${scanResult.moscaRisk.moscaTheorem.Z_qDayHorizonYears}y)`
    );
  }
  if (!policy.allow_shadow_crypto && (s.shadowCryptoCount || 0) > 0) {
    violations.push(`Shadow crypto dependencies detected (${s.shadowCryptoCount}) in lockfiles`);
  }

  return {
    passed: violations.length === 0,
    policy,
    violations
  };
}
