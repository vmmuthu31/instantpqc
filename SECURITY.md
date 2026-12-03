# Security Policy

## Reporting a Vulnerability

If you discover a security issue in Instant PQC's migration rules, generated adapters, or CLI, please open a private security advisory on the repository rather than filing a public issue with exploit details.

## Cryptographic Guidance

Instant PQC defaults to **Hybrid Mode** (`X25519+ML-KEM-768` and `Ed25519+ML-DSA-65`) so applications retain classical security guarantees while gaining post-quantum resistance against Harvest-Now-Decrypt-Later attacks.
