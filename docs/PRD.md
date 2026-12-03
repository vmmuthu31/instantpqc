# Product Requirements Document (PRD): Instant PQC v2.0 — Full-Spectrum SAST, DAST, Quantum Risk & Crypto-Agility Platform

**Status:** Approved for Roadmap  
**Reference Standards:** NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST SP 800-208 (LMS/XMSS), NIST SP 1800-38 (Vol. A–C), NSA CNSA 2.0, OWASP CycloneDX 1.6 / ECMA-424 CBOM, OASIS SARIF 2.1.0  

---

## 1. Executive Summary & Security Philosophy

**Instant PQC** is an open-source, multi-language Post-Quantum Cryptography (PQC) platform that converts any application (JS/TS, Python, Go, Rust, Java, C++) into quantum-resistant standards in a single command.

**Version 2.0** expands Instant PQC into a **full-spectrum cryptographic security platform** combining **SAST**, **DAST**, **probabilistic quantum risk modeling**, **universal compliance exports (SARIF, CBOM, CSV, HTML/MD, SIEM)**, **AST-accurate codemods**, and **crypto-agility** with zero silent fallbacks.

### Core Security Tenets
1. **Zero Silent Classical Fallbacks:** Never silently downgrade to classical-only RSA/ECDH/ECDSA in `strict` or `cnsa2` modes.
2. **Defense-in-Depth (SAST + DAST):** Combine static source/dependency analysis with live dynamic endpoint & runtime verification.
3. **Quantified Risk & Probabilities:** Score every finding using Mosca's Theorem, Harvest-Now-Decrypt-Later (HNDL) exposure probability, and CNSA 2.0 deadline proximity.
4. **100% Offline & Verifiable:** Core scanning, conversion, and exports run air-gapped with zero external telemetry.

---

## 2. SAST (Static Application Security Testing) & AST Engine (P0)

### 2.1 Syntax-Aware AST & Taint Analysis
- **Tree-sitter / Native AST Parsers:** Upgrade from regex-only matching to AST-level analysis across JS/TS, Python, Go, Rust, Java, and C++.
- **Dataflow & Taint Tracking:** Trace cryptographic keys, IVs, nonces, and algorithm strings from config/env variables into crypto APIs (e.g., `const alg = config.jwtAlg; jwt.sign(payload, key, { algorithm: alg })`).
- **Hardcoded Secret & Weak-Parameter Detection:** Flag hardcoded RSA/EC private keys, static IVs, ECB mode, RSA < 2048-bit, and `AES-128` (Grover-weakened).

### 2.2 Transitive Dependency ("Shadow Crypto") Scanning
- Parse lockfiles (`package-lock.json`, `yarn.lock`, `poetry.lock`, `go.sum`, `Cargo.lock`, `pom.xml`, `build.gradle`) to detect indirect quantum-vulnerable packages (e.g., legacy JWT, SSH, TLS, or ACME libraries).

### 2.3 AST Codemods & `--verify-build` Gate
- Rewrite imports, key generation, signing, and TLS blocks to use `instant_pqc_adapter` cleanly.
- Output unified `.patch` diffs alongside direct edits.
- **`--verify-build`:** Automatically run the project's test/build command (`npm test`, `pytest`, `go test ./...`, `mvn test`, `cargo test`) after conversion and auto-rollback via `.instant-pqc-backup/` if any test fails.

---

## 3. DAST (Dynamic Application Security Testing) & Runtime Probing (P0)

### 3.1 Live Protocol & Endpoint Probing (`instant-pqc probe`)
- **TLS 1.3 / QUIC / HTTPS / gRPC / SSH Probing:** Actively handshake with live endpoints (`host:port`) to verify:
  - Negotiated TLS version (`TLSv1.3` required; flag `TLSv1.2` or lower).
  - Active PQC hybrid key exchange (`X25519MLKEM768`, `MLKEM1024`, or fallback detection).
  - Peer certificate chain signature algorithm (flag RSA/ECDSA leaf & intermediate CAs).
- **Anti-Downgrade DAST Fuzzing:** Send classical-only `ClientHello` / cipher suites to verify the server rejects downgrades when configured in `strict` or `cnsa2` mode.
- **Payload & MTU Stress Probing:** Test APIs, JWT headers, and TLS handshakes with larger PQC keys/signatures (~1.2 KB ML-KEM-768 ciphertext, ~3.3 KB ML-DSA-65 signature) to catch truncation or packet-fragmentation failures.

### 3.2 Runtime / IAST Crypto Telemetry (Optional Hook)
- Lightweight runtime interceptor in generated adapters that logs any classical-only fallback or unapproved algorithm invocation during integration tests.

---

## 4. Quantum Risk & Probability Modeling Engine (P0)

### 4.1 Mosca's Theorem Risk Calculator ($X + Y > Z$)
Compute a per-asset and project-wide **Quantum Break Probability & Urgency Score**:
- **$X$ (Data Shelf-Life):** Configurable confidentiality horizon (e.g., 5, 10, 20+ years for healthcare, defense, financial, or PII data).
- **$Y$ (Migration Time):** Estimated engineering/deployment time based on language, dependency depth, and firmware/hardware coupling.
- **$Z$ (Q-Day / Cryptanalytic Horizon):** Configurable threat horizon (defaulting to NSA CNSA 2.0 2025–2035 milestones).
- **Output:** If $X + Y > Z$, flag as **IMMEDIATE HNDL BREACH RISK** with a quantified probability band (`LOW`, `ELEVATED`, `HIGH`, `CRITICAL`).

### 4.2 Algorithm-Specific Threat Weighting
- **Shor's Algorithm Targets (CRITICAL — 100% Break Probability post-CRQC):** `RSA`, `ECDSA`, `ECDH`, `DH`, `Ed25519`, `X25519`.
- **Firmware & Hardware Roots of Trust (P0):** `PKCS7_sign`, `CMS_sign`, `X509Certificate2`, `secure_boot` (highest operational lock-in risk).
- **Grover's Algorithm Targets (MEDIUM — Effective Bit-Security Halved):** `AES-128` (drops to 64-bit), `SHA-1`/`MD5` (broken).

---

## 5. Universal Export & Compliance Suite (`instant-pqc export`) (P0)

Support one-command export into all industry-standard security and compliance formats:

| Format | Flag / Output | Target Consumer |
| :--- | :--- | :--- |
| **SARIF 2.1.0** | `--format sarif` (`instant-pqc.sarif`) | GitHub Code Scanning, GitLab SAST, Azure DevOps, VS Code SARIF Viewer |
| **CycloneDX 1.6 / ECMA-424 CBOM** | `--format cbom` (`cbom.json`) | OWASP Dependency-Track, Enterprise Governance, NSA 3-Step Inventory |
| **JSON / NDJSON** | `--format json` / `ndjson` | SIEMs (Splunk, Datadog, Chronicle), custom pipelines |
| **CSV** | `--format csv` (`pqc-audit.csv`) | GRC spreadsheets, auditor evidence packages |
| **Executive HTML / Markdown** | `--format html` / `md` | CISO / Board readiness reports, CNSA 2.0 gap summaries |

---

## 6. Policy-as-Code, Infrastructure, KMS/HSM & Signing (P1)

### 6.1 Policy-as-Code (`pqc-policy.yaml`)
- Define enforceable rules: `mode: cnsa2 | strict | hybrid`, `min_readiness_score: 90`, `allow_classical_fallback: false`, `max_hndl_risk: low`.
- `instant-pqc verify --policy pqc-policy.yaml` acts as a fail-closed CI/CD gate.

### 6.2 X.509 Certificates & IaC Converters
- **PKI / Keystore Scanner:** Inspect `.pem`, `.crt`, `.key`, `.p12`, `.jks` files for RSA/ECDSA certs and expiration timelines.
- **IaC & Proxy Upgrades:** Scan and convert `nginx.conf`, `envoy.yaml`, `Dockerfile`, `*.tf` (Terraform), and Kubernetes Ingress manifests to enforce TLS 1.3 and `X25519MLKEM768`.

### 6.3 KMS / HSM Crypto-Agility & Hybrid Code Signing
- **Pluggable KMS/HSM Providers:** Abstract key operations behind a unified adapter interface supporting Local PQC (`@noble/post-quantum`, `pqcrypto`, `circl`, `liboqs`), AWS KMS, GCP Cloud KMS, HashiCorp Vault, and PKCS#11 HSMs.
- **Hybrid Artifact Signing (`instant-pqc sign`):** Dual-sign release artifacts (`Ed25519 + ML-DSA-65` or `ML-DSA-87` / `LMS` for firmware).

---

## 7. Performance & Interoperability Benchmarking (`instant-pqc bench`) (P2)

- Align with **NIST SP 1800-38 Vol. C** by benchmarking keygen, encapsulation, signing, and verification latency plus memory/bandwidth overhead for `X25519+ML-KEM-768`, `ML-KEM-1024`, and `ML-DSA-87` on the host environment.

---

## 8. Phased Delivery Roadmap

1. **v1.1 (SAST + Exports + Policy):** `pqc-policy.yaml` CI gates, `instant-pqc export` (CSV, HTML, Markdown, NDJSON alongside SARIF & CBOM), lockfile shadow-crypto scanning, and Mosca's Theorem probability scoring.
2. **v1.2 (DAST + Infra + Signing):** Enhanced DAST anti-downgrade probing (`probe --fuzz`), X.509/PEM cert scanner, Nginx/Envoy/Terraform TLS PQC converter, and hybrid code-signing helper.
3. **v2.0 (AST Codemods + KMS Agility):** Tree-sitter AST codemods with `--verify-build` auto-rollback, Cloud KMS/HSM provider plugins, IAST runtime hooks, and `instant-pqc bench`.
