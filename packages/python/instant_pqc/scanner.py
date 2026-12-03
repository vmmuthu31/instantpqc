import os
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Dict, Any

IGNORED_DIRS = {
    "node_modules", ".git", "dist", "build", "target",
    ".venv", "venv", "__pycache__", ".instant-pqc-backup"
}

LANGUAGE_EXTENSIONS = {
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".py": "python",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".h": "cpp", ".hpp": "cpp",
}

MANIFEST_FILES = {
    "package.json": "javascript",
    "requirements.txt": "python",
    "pyproject.toml": "python",
    "go.mod": "go",
    "Cargo.toml": "rust",
    "pom.xml": "java",
    "CMakeLists.txt": "cpp",
}

RULES = [
    ("py-rsa-ec", ["python"], "CRITICAL", r"(?:rsa|ec|dsa|dh|x25519|ed25519)\.(?:generate_private_key|generate_parameters|X25519PrivateKey|Ed25519PrivateKey)", "RSA/ECC/DH", "X25519+ML-KEM-768 / ML-DSA-65"),
    ("py-ssl", ["python"], "HIGH", r"ssl\.(?:create_default_context|SSLContext)\s*\(", "Classical SSLContext", "TLS 1.3 + PQC Hybrid"),
    ("py-weak-hash", ["python"], "MEDIUM", r"hashlib\.(?:md5|sha1)\s*\(", "MD5/SHA-1", "SHA3-256"),
    ("js-classical", ["javascript", "typescript"], "CRITICAL", r"generateKeyPair(?:Sync)?\s*\(\s*['\"](?:rsa|ec|dsa|ed25519|x25519)['\"]|create(?:DiffieHellman|ECDH)\s*\(", "RSA/ECC/DH", "X25519+ML-KEM-768 / ML-DSA-65"),
    ("js-aes128", ["javascript", "typescript"], "MEDIUM", r"['\"]aes-128-(?:gcm|cbc|ctr)['\"]", "AES-128", "AES-256-GCM"),
    ("js-weak-hash", ["javascript", "typescript"], "MEDIUM", r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\)", "MD5/SHA-1", "SHA3-256"),
    ("go-classical", ["go"], "CRITICAL", r"\"(?:crypto/rsa|crypto/ecdsa|crypto/elliptic|crypto/dsa)\"", "Go RSA/ECDSA/DSA", "ML-KEM-768 / ML-DSA-65"),
    ("go-tls", ["go"], "HIGH", r"&?tls\.Config\s*\{", "Go tls.Config", "X25519MLKEM768"),
    ("rust-classical", ["rust"], "CRITICAL", r"\b(?:RsaPrivateKey|RsaPublicKey|SigningKey|EphemeralSecret|p256::|k256::|x25519_dalek::|ed25519_dalek::)", "Rust RSA/ECC", "pqcrypto_mlkem / pqcrypto_mldsa"),
    ("java-classical", ["java"], "CRITICAL", r"(?:KeyPairGenerator|Signature)\.getInstance\s*\(\s*\"[^\"]*(?:RSA|EC|DSA|DiffieHellman)[^\"]*\"\s*\)", "Java JCA RSA/EC", "ML-KEM / ML-DSA (BouncyCastle)"),
    ("cpp-classical", ["cpp"], "CRITICAL", r"\b(?:RSA_generate_key|RSA_new|EC_KEY_new|DH_new|EVP_PKEY_RSA|EVP_PKEY_EC)\b", "OpenSSL RSA/EC/DH", "liboqs ML-KEM-768 / ML-DSA-65"),
]


@dataclass
class Finding:
    rule_id: str
    file: str
    line: int
    language: str
    severity: str
    current_algorithm: str
    recommended_pqc: str
    line_preview: str


def scan_project(target_dir: str) -> Dict[str, Any]:
    root = Path(target_dir).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")

    findings: List[Finding] = []
    languages = set()
    manifests = []
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fname in MANIFEST_FILES:
                manifests.append(str(fpath.relative_to(root)))
                languages.add(MANIFEST_FILES[fname])

            if fname.startswith("instant_pqc_adapter") or fname == "InstantPqcAdapter.java":
                continue

            ext = fpath.suffix.lower()
            lang = LANGUAGE_EXTENSIONS.get(ext)
            if not lang:
                continue

            languages.add(lang)
            files_scanned += 1
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            for idx, line in enumerate(text.splitlines(), start=1):
                if "[Instant-PQC]" in line or "X25519MLKEM768" in line:
                    continue
                for rule_id, langs, severity, pattern, curr, rec in RULES:
                    if lang in langs and re.search(pattern, line):
                        findings.append(
                            Finding(
                                rule_id=rule_id,
                                file=str(fpath.relative_to(root)),
                                line=idx,
                                language=lang,
                                severity=severity,
                                current_algorithm=curr,
                                recommended_pqc=rec,
                                line_preview=line.strip(),
                            )
                        )

    return {
        "root": str(root),
        "languages": sorted(languages),
        "manifests": manifests,
        "files_scanned": files_scanned,
        "total_findings": len(findings),
        "findings": [asdict(f) for f in findings],
    }
