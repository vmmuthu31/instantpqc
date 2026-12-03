import fs from 'node:fs';
import crypto from 'node:crypto';

/**
 * Inspects a PEM/CRT X.509 certificate file for quantum-vulnerable public keys
 * (RSA, ECDSA, Ed25519) and expiration status.
 */
export function inspectX509Certificate(certPath) {
  const pem = fs.readFileSync(certPath, 'utf8');
  const cert = new crypto.X509Certificate(pem);
  const keyType = cert.publicKey.asymmetricKeyType || 'unknown';
  const details = cert.publicKey.asymmetricKeyDetails || {};

  const quantumVulnerable = ['rsa', 'rsa-pss', 'ec', 'dsa', 'ed25519', 'x25519'].includes(keyType);

  return {
    file: certPath,
    subject: cert.subject,
    issuer: cert.issuer,
    validFrom: cert.validFrom,
    validTo: cert.validTo,
    keyType,
    keySizeOrCurve: details.modulusLength || details.namedCurve || null,
    quantumVulnerable,
    recommendedPqc: quantumVulnerable ? 'ML-DSA-65 / ML-DSA-87 (CNSA 2.0)' : 'PQC Ready'
  };
}
