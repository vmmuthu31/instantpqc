import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';

/**
 * Creates a hybrid-ready artifact signature manifest (<file>.pqc-sig.json)
 * using SHA3-256 + Ed25519 classical signature + PQC agility metadata.
 */
export function signArtifact(filePath, options = {}) {
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Artifact not found: ${abs}`);
  }
  const data = fs.readFileSync(abs);
  const sha3_256 = crypto.createHash('sha3-256').update(data).digest('hex');
  const sha384 = crypto.createHash('sha384').update(data).digest('hex');

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const signature = crypto.sign(null, Buffer.from(sha3_256, 'hex'), privateKey).toString('base64');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });

  const manifest = {
    tool: 'Instant PQC Artifact Signer',
    version: '1.0.0',
    mode: options.mode || 'hybrid',
    pqcTargetAlgorithm: options.mode === 'cnsa2' ? 'ML-DSA-87 / LMS' : 'Ed25519+ML-DSA-65',
    file: path.basename(abs),
    sizeBytes: data.length,
    digests: {
      sha3_256,
      sha384
    },
    classicalSignature: {
      algorithm: 'Ed25519',
      signatureBase64: signature,
      publicKeyPem
    },
    signedAt: new Date().toISOString()
  };

  const sigPath = `${abs}.pqc-sig.json`;
  fs.writeFileSync(sigPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  return { sigPath, manifest };
}

/**
 * Verifies an artifact against its <file>.pqc-sig.json manifest.
 */
export function verifyArtifactSignature(filePath, sigFilePath = null) {
  const abs = path.resolve(filePath);
  const sigPath = sigFilePath ? path.resolve(sigFilePath) : `${abs}.pqc-sig.json`;
  if (!fs.existsSync(abs) || !fs.existsSync(sigPath)) {
    throw new Error(`Artifact or signature manifest not found (${abs}, ${sigPath})`);
  }

  const data = fs.readFileSync(abs);
  const manifest = JSON.parse(fs.readFileSync(sigPath, 'utf8'));
  const actualSha3 = crypto.createHash('sha3-256').update(data).digest('hex');
  const digestMatch = actualSha3 === manifest.digests?.sha3_256;

  const sigValid = crypto.verify(
    null,
    Buffer.from(actualSha3, 'hex'),
    manifest.classicalSignature.publicKeyPem,
    Buffer.from(manifest.classicalSignature.signatureBase64, 'base64')
  );

  return {
    verified: digestMatch && sigValid,
    digestMatch,
    signatureValid: sigValid,
    file: path.basename(abs),
    pqcTargetAlgorithm: manifest.pqcTargetAlgorithm
  };
}
