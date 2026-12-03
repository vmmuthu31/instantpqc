# Product Requirements Document (PRD): Instant PQC v2.0 — Security-Hardened & Crypto-Agile Edition

**Status:** Proposed  
**Reference Standards:** NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST SP 800-208 (LMS/XMSS), NIST SP 1800-38 (Vol. A–C), NSA CNSA 2.0, OWASP CycloneDX 1.6 / ECMA-424 CBOM  

---

## 1. Executive Summary & Security Philosophy

**Instant PQC v1.0** established single-command scanning, dependency injection, weak-primitive upgrading, NSA 3-step CBOM generation, SARIF 2.1.0 export, live TLS probing, and rollback across JS/TS, Python, Go, Rust, Java, and C++.

**Instant PQC v2.0** evolves the platform from a **code-level migration helper** into a **defense-in-depth, crypto-agile security platform** that guarantees:
1. **Zero Silent Classical Fallbacks** — Never silently downgrade to classical-only RSA/ECDH/ECDSA in strict or CNSA 2.0 modes.
2. **AST-Accurate Refactoring** — Replace regex-only line edits with syntax-aware AST codemods and automated post-conversion test verification.
3. **Full-Stack Coverage** — Cover transitive dependencies ("shadow crypto"), IaC/containers/TLS proxies, X.509 certificates, code-signing pipelines, and Cloud KMS/HSMs.

---

## 2. Core Feature Requirements (v2.0)

### Pillar 1: AST-Level Codemods & Verified Refactoring (P0)
- **Requirement:** Integrate Tree-sitter (or native language AST parsers) for JS/TS, Python, Go, Rust, Java, and C++.
- **Behavior:**
  - Automatically rewrite imports, key generation, signing, and TLS server blocks to call the generated `instant_pqc_adapter` without breaking surrounding control flow.
  - Generate unified `.patch` diffs alongside direct writes.
  - **Auto-Verify Gate:** After `instant-pqc convert`, optionally run the project's native test/build command (`--verify-build`, e.g., `npm test`, `pytest`, `go test ./...`) and auto-rollback if the build breaks.

### Pillar 2: Policy-as-Code & Anti-Downgrade Enforcement (P0)
- **Requirement:** Introduce `pqc-policy.yaml` for enterprise/open-source governance.
- **Behavior:**
  - Enforce allowed modes (`hybrid`, `strict`, `cnsa2`), minimum NIST security levels (Level 3 or Level 5), and deadlines (e.g., CNSA 2.0 timelines).
  - **Fail-Closed CI Gate:** `instant-pqc verify --policy pqc-policy.yaml` exits non-zero if any unapproved classical primitive, weak hash (`MD5`/`SHA-1`), or `AES-128` exists, or if a TLS config permits TLS < 1.3 or lacks a PQC hybrid group.
  - **Runtime Downgrade Guard:** Generated adapters emit a hard error (in `strict`/`cnsa2`) or security telemetry event if a peer attempts to negotiate classical-only crypto.

### Pillar 3: Transitive Dependency ("Shadow Crypto") & Full CBOM (P0)
- **Requirement:** Upgrade `inventory` to parse lockfiles (`package-lock.json`, `yarn.lock`, `poetry.lock`, `go.sum`, `Cargo.lock`, `pom.xml`) and container/binary artifacts.
- **Behavior:**
  - Detect indirect cryptographic dependencies (e.g., transitive JWT, TLS, or SSH libraries using classical curves).
  - Output full **ECMA-424 / CycloneDX 1.6 CBOM** (`cbom.json`) with algorithm OIDs, key sizes, HNDL (Harvest-Now-Decrypt-Later) risk scores, and data-lifespan tags.

### Pillar 4: Infrastructure, Certificates & Root-of-Trust Scanning (P1)
- **Requirement:** Extend scanning beyond application source code to infrastructure and PKI artifacts.
- **Behavior:**
  - **X.509 / PEM / Keystore Scanner:** Scan `.pem`, `.crt`, `.key`, `.p12`, `.jks` files for RSA-2048/ECDSA certificates and flag expiration/migration urgency.
  - **IaC & Proxy Converters:** Scan and upgrade `nginx.conf`, `envoy.yaml`, `Dockerfile`, `terraform` (`*.tf`), and Kubernetes Ingress manifests to enforce TLS 1.3 and `X25519MLKEM768`.
  - **Hybrid Artifact/Code Signing (`instant-pqc sign`):** Provide dual-signing helpers (`Ed25519 + ML-DSA-65` or `ML-DSA-87` / `LMS` for firmware) so release artifacts are quantum-resistant.

### Pillar 5: KMS / HSM Crypto-Agility Providers (P1)
- **Requirement:** Abstract key storage and cryptographic operations behind a unified **Crypto-Agility Provider Interface** in generated adapters.
- **Behavior:**
  - Support pluggable backends: Local PQC (`@noble/post-quantum`, `pqcrypto`, `circl`, `liboqs`), AWS KMS, GCP Cloud KMS, HashiCorp Vault, and PKCS#11 HSMs.
  - Flag key-size/signature-size limits (e.g., ML-DSA-65 signatures are ~3.3 KB vs 64 bytes for Ed25519) before migration so databases, JWT headers, and HSMs don't truncate keys.

### Pillar 6: Performance & Interoperability Benchmarking (`instant-pqc bench`) (P2)
- **Requirement:** Align with **NIST SP 1800-38 Volume C** by measuring the real-world impact of PQC on the target app.
- **Behavior:**
  - Benchmark keygen/encapsulate/sign/verify latency and payload/packet size overhead for `X25519+ML-KEM-768` and `ML-KEM-1024` / `ML-DSA-87`.
  - Warn if HTTP headers, JWTs, or UDP/TLS handshakes risk MTU packet fragmentation.

---

## 3. Non-Functional Security Requirements

| Requirement | Specification |
| :--- | :--- |
| **Offline / Air-Gapped Operation** | `scan`, `inventory`, `convert`, and `verify` must work 100% offline with zero telemetry or external network calls. |
| **Supply-Chain Integrity** | All npm/pip/Cargo/Maven/Go releases of Instant PQC must be reproducibly built and signed with SLSA provenance + PQC signatures. |
| **Safe Mutation & Auditability** | Every file edit must be backed up (`.instant-pqc-backup/`), logged in `pqc-manifest.json`, and reversible via `instant-pqc rollback`. |
| **Constant-Time Backends** | Generated adapters must only bind to vetted, constant-time PQC implementations (`@noble/post-quantum`, `liboqs`, `circl`, `BouncyCastle`, `pqcrypto`). |

---

## 4. Phased Delivery Roadmap

1. **v1.1 (Immediate Hardening):** `pqc-policy.yaml` CI enforcement, X.509/PEM certificate scanner, and lockfile ("shadow crypto") parsing.
2. **v1.2 (Infra & Signing):** Nginx/Envoy/Terraform TLS 1.3 + `X25519MLKEM768` converter and hybrid code-signing helper.
3. **v2.0 (AST & KMS Agility):** Tree-sitter AST codemods with `--verify-build` auto-rollback, Cloud KMS/HSM provider plugins, and `instant-pqc bench` (NIST SP 1800-38 Vol. C).
