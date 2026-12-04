# Instant PQC

**Convert any application to NIST Post-Quantum Cryptography (PQC) and NSA CNSA 2.0 in a single command.**

Classical public-key algorithms (`RSA`, `ECDSA`, `ECDH`, `DH`, `Ed25519`) are vulnerable to quantum computers running Shor's algorithm and "Harvest Now, Decrypt Later" (HNDL) attacks. **Instant PQC** provides full-spectrum SAST, DAST, Mosca's Theorem ($X+Y>Z$) quantum risk scoring, CBOM/SARIF/CSV/HTML exports, unified `.patch` diffs, DB/JWT size preflight, live interactive dashboards, and single-command PQC conversion across **JavaScript/TypeScript, Python, Go, Rust, Java, C++, C#, PHP, Ruby, Kotlin, Swift, Dockerfiles, and IaC**.

---

## Single-Command Quickstart

```bash
# 1. Scan codebase (SAST + Taint + Multi-line TLS + Dockerfile OpenSSL + Mosca Risk)
npx instant-pqc scan ./my-app

# 2. Generate NSA 3-Step Cryptographic Bill of Materials (CBOM)
npx instant-pqc inventory ./my-app --write

# 3. Check SQL/Prisma/ORM/Cookie sizes for PQC key & signature truncation
npx instant-pqc preflight ./my-app

# 4. Launch interactive local security dashboard (or export standalone HTML)
npx instant-pqc ui ./my-app
npx instant-pqc ui ./my-app --out pqc-dashboard.html

# 5. Convert in one command (hybrid | strict | cnsa2)
npx instant-pqc convert ./my-app --mode hybrid
npx instant-pqc convert ./my-app --mode cnsa2 --verify-build "npm test"

# 6. Or generate a git-apply unified patch without editing files
npx instant-pqc convert ./my-app --diff

# 7. Rollback if needed
npx instant-pqc rollback ./my-app
```

---

## Full CLI Command Reference

| Command | Purpose |
| :--- | :--- |
| `scan [path] [--sarif] [--json]` | SAST, `.pqcignore`, inline suppressions, X.509 cert scan, shadow-crypto lockfiles, Mosca ($X+Y>Z$) & Readiness Score |
| `inventory [path] [--write]` | Generates CycloneDX-compatible `cbom.json` aligned with NSA 3-Step guidance |
| `export [path] --format <fmt>` | Export `sarif`, `cbom`, `json`, `ndjson`, `csv`, `html`, or `md` (`--out <file>`) |
| `preflight [path]` | Detects SQL/Prisma/ORM `VARCHAR` & 4 KB cookie truncation risks for ML-KEM / ML-DSA |
| `convert [path] [options]` | Upgrades dependencies, IaC (`nginx.conf`, `.tf`), weak hashes/ciphers, and generates PQC adapters (`--mode`, `--diff`, `--dry-run`, `--verify-build`) |
| `rollback [path]` | Restores original files from `.instant-pqc-backup/` |
| `probe <host[:port]> [--fuzz]` | DAST probe of live TLS 1.3 endpoints and legacy TLS 1.2 anti-downgrade enforcement |
| `cert <file.pem\|crt>` | Inspects X.509 certificate public key algorithm, size, and expiration |
| `bench` | NIST SP 1800-38 Vol. C host crypto benchmark & 1500B MTU fragmentation check |
| `sign <file>` / `verify-sig <file>` | Signs & verifies release artifacts with SHA3-256/SHA-384 + PQC-agile manifests |
| `init-hooks [path]` | Installs `.git/hooks/pre-commit` running `npx instant-pqc verify .` |
| `verify [path] [--policy <file>]` | Fail-closed CI/CD & `pqc-policy.yaml` compliance gate |

---

## Supported Ecosystems & Packages

| Language | Package / Registry | PQC Backend Target | Location |
| :--- | :--- | :--- | :--- |
| **JavaScript / TypeScript** | `npm` (`instant-pqc`) | `@noble/post-quantum` + TLS 1.3 `X25519MLKEM768` + Cloud KMS/Vault | [`packages/core-cli`](packages/core-cli) |
| **Python** | `pip` (`instant-pqc`) | `pqcrypto` (ML-KEM-768 / ML-DSA-65) | [`packages/python`](packages/python) |
| **Go** | Go Module (`instant-pqc-go`) | `github.com/cloudflare/circl` + `crypto/tls` | [`packages/go`](packages/go) |
| **Rust** | Cargo (`instant-pqc`) | `pqcrypto-mlkem` / `pqcrypto-mldsa` | [`packages/rust`](packages/rust) |
| **Java** | Maven (`io.instantpqc:instant-pqc`) | BouncyCastle (`bcprov-jdk18on`) | [`packages/java`](packages/java) |
| **C++** | CMake (`instant_pqc`) | `liboqs` (`OQS_KEM_ml_kem_768`) | [`packages/cpp`](packages/cpp) |

---

## Cloud KMS / HSM Crypto-Agility Providers

Generated JS/TS adapters include `createCryptoAgilityProvider(provider, config)` supporting:
- `local` (`@noble/post-quantum` / `node:crypto`)
- `aws-kms` (`@aws-sdk/client-kms` with `AWS_KMS_KEY_ID`)
- `gcp-kms` (Cloud KMS REST API with `GCP_KMS_KEY_RESOURCE` + `GOOGLE_OAUTH_ACCESS_TOKEN`)
- `azure-kv` (Azure Key Vault REST API with `AZURE_KEY_VAULT_URL` + `AZURE_KEY_NAME` + `AZURE_ACCESS_TOKEN`)
- `vault` (HashiCorp Vault Transit API with `VAULT_ADDR` + `VAULT_TOKEN`)

---

## Development, Testing & Release

```bash
# Run Node.js / npm CLI tests
npm test

# Run Python package tests
PYTHONPATH=packages/python python3 -m unittest discover -s packages/python/tests -v

# Run Go package tests
cd packages/go && go test ./...
```

Tagging `v*.*.*` triggers [`.github/workflows/release.yml`](.github/workflows/release.yml) to test, sign the release tarball (`instant-pqc sign --mode cnsa2`), and publish to **npm**, **PyPI**, **crates.io**, and **Maven Central**.

---

## License

MIT License — see [LICENSE](LICENSE). Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/PRD.md](docs/PRD.md).
