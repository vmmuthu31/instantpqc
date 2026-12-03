//! Instant PQC for Rust
//!
//! Provides NIST FIPS 203 (ML-KEM-768) and FIPS 204 (ML-DSA-65) migration profiles
//! and source-level quantum vulnerability scanning for Rust projects.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcMode {
    Hybrid,
    Strict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqcProfile {
    pub kem: &'static str,
    pub signature: &'static str,
    pub symmetric: &'static str,
}

pub fn default_profile(mode: PqcMode) -> PqcProfile {
    match mode {
        PqcMode::Hybrid => PqcProfile {
            kem: "X25519+ML-KEM-768",
            signature: "Ed25519+ML-DSA-65",
            symmetric: "AES-256-GCM",
        },
        PqcMode::Strict => PqcProfile {
            kem: "ML-KEM-768",
            signature: "ML-DSA-65",
            symmetric: "AES-256-GCM",
        },
    }
}

/// Scans Rust source text for quantum-vulnerable classical primitives.
pub fn scan_rust_source(source: &str) -> Vec<(usize, String)> {
    let patterns = [
        "RsaPrivateKey",
        "RsaPublicKey",
        "EphemeralSecret",
        "p256::",
        "x25519_dalek::",
        "ed25519_dalek::",
        "Aes128",
    ];
    let mut findings = Vec::new();
    for (idx, line) in source.lines().enumerate() {
        if line.contains("[Instant-PQC]") {
            continue;
        }
        if patterns.iter().any(|p| line.contains(p)) {
            findings.push((idx + 1, line.trim().to_string()));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_classical_rust_crypto() {
        let src = "use rsa::RsaPrivateKey;\nlet cipher = Aes128::new(&key);\n";
        let hits = scan_rust_source(src);
        assert_eq!(hits.len(), 2);
    }
}
