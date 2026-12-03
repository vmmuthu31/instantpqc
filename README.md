# Instant PQC

**Convert any application to NIST Post-Quantum Cryptography (PQC) in a single command.**

Classical public-key algorithms (`RSA`, `ECDSA`, `ECDH`, `DH`, `Ed25519`) are vulnerable to quantum computers running Shor's algorithm and "Harvest Now, Decrypt Later" attacks. **Instant PQC** scans your codebase—regardless of programming language—and upgrades dependencies, TLS configurations, weak hashes/ciphers, and asymmetric crypto hooks to modern NIST PQC standards (**ML-KEM / FIPS 203**, **ML-DSA / FIPS 204**, **SLH-DSA / FIPS 205**).

---

## Single-Command Conversion

```bash
# Scan any project for quantum-vulnerable cryptography
npx instant-pqc scan ./my-app

# Generate NSA 3-Step Cryptographic Bill of Materials (CBOM)
npx instant-pqc inventory ./my-app --write

# Convert any project in one command (Hybrid X25519+ML-KEM-768 by default)
npx instant-pqc convert ./my-app

# Convert using NSA CNSA 2.0 profile (ML-KEM-1024, ML-DSA-87, SHA-384, AES-256-GCM)
npx instant-pqc convert ./my-app --mode cnsa2

# Preview changes without modifying files
npx instant-pqc convert ./my-app --dry-run

# Verify 0 unmitigated vulnerabilities remain
npx instant-pqc verify ./my-app
```

Or via Python (`pip`):

```bash
pip install instant-pqc
instant-pqc convert ./my-app
```

---

## Supported Ecosystems & Packages

| Language | Package / Registry | PQC Backend Target | Location |
| :--- | :--- | :--- | :--- |
| **JavaScript / TypeScript** | `npm` (`instant-pqc`) | `@noble/post-quantum` + TLS 1.3 `X25519MLKEM768` | [`packages/core-cli`](packages/core-cli) |
| **Python** | `pip` (`instant-pqc`) | `pqcrypto` (ML-KEM-768 / ML-DSA-65) | [`packages/python`](packages/python) |
| **Go** | Go Module (`instant-pqc-go`) | `github.com/cloudflare/circl` + `crypto/tls` | [`packages/go`](packages/go) |
| **Rust** | Cargo (`instant-pqc`) | `pqcrypto-mlkem` / `pqcrypto-mldsa` | [`packages/rust`](packages/rust) |
| **Java** | Maven (`io.instantpqc:instant-pqc`) | BouncyCastle (`bcprov-jdk18on`) | [`packages/java`](packages/java) |
| **C++** | CMake (`instant_pqc`) | `liboqs` (`OQS_KEM_ml_kem_768`) | [`packages/cpp`](packages/cpp) |

---

## NIST PQC Standards Used

- **Key Encapsulation (KEM)**: `X25519+ML-KEM-768` (Hybrid, default) or `ML-KEM-768` (Strict) — **NIST FIPS 203**
- **Digital Signatures**: `Ed25519+ML-DSA-65` (Hybrid, default) or `ML-DSA-65` (Strict) — **NIST FIPS 204**
- **Stateless Hash Signatures**: `SLH-DSA-SHA2-128s` — **NIST FIPS 205**
- **Symmetric & Hashing (Grover Mitigation)**: `AES-256-GCM` and `SHA3-256`

---

## Development & Testing

```bash
# Run Node.js / npm CLI tests
npm test

# Try scanning the included vulnerable demo app
node packages/core-cli/bin/instant-pqc.js scan examples/vulnerable-web-app

# Run Python package tests
PYTHONPATH=packages/python python3 -m unittest discover -s packages/python/tests -v

# Run Go package tests
cd packages/go && go test ./...
```

---

## License

MIT License — see [LICENSE](LICENSE). Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).
