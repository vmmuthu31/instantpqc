import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';

/**
 * Benchmarks local cryptographic operations and reports NIST SP 1800-38 Vol. C
 * PQC payload & MTU fragmentation readiness.
 */
export function runPqcBenchmark(iterations = 100) {
  const payload = Buffer.from('instant-pqc-benchmark-payload-2026');

  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) {
    crypto.createHash('sha3-256').update(payload).digest();
  }
  const sha3Ms = Number((performance.now() - t0).toFixed(2));

  const t1 = performance.now();
  for (let i = 0; i < iterations; i++) {
    crypto.createHash('sha384').update(payload).digest();
  }
  const sha384Ms = Number((performance.now() - t1).toFixed(2));

  const t2 = performance.now();
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const keygenMs = Number((performance.now() - t2).toFixed(2));

  const t3 = performance.now();
  const sig = crypto.sign(null, payload, privateKey);
  const ok = crypto.verify(null, payload, publicKey, sig);
  const signVerifyMs = Number((performance.now() - t3).toFixed(2));

  return {
    iterations,
    hostBaseline: {
      sha3_256_totalMs: sha3Ms,
      sha384_totalMs: sha384Ms,
      ed25519_keygenMs: keygenMs,
      ed25519_signVerifyMs: signVerifyMs,
      verified: ok
    },
    nistSp1800_38_PayloadImpact: {
      ethernetMtuBytes: 1500,
      mlKem768_ClientHelloApproxBytes: 1350,
      mlKem1024_ClientHelloApproxBytes: 1750,
      mlDsa65_SignatureBytes: 3309,
      mlDsa87_SignatureBytes: 4627,
      mtuFragmentationWarning:
        'ML-KEM-1024 and ML-DSA-65/87 exceed single 1500B Ethernet MTU; ensure TCP/QUIC segmentation & HTTP header limits (>= 8KB) are configured.'
    }
  };
}
