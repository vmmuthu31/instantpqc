import hashlib
import hmac
import json
import os
import re
import time
from pathlib import Path
from typing import Dict, Any
from .scanner import scan_project, IGNORED_DIRS

PREFLIGHT_EXTS = {".sql", ".prisma", ".py", ".ts", ".js", ".go", ".java"}
CRYPTO_FIELD_RE = re.compile(r"(?:public_key|pub_key|signature|sig|cert|certificate|token|jwt|kem_ct|ciphertext)", re.I)


def run_preflight(target_dir: str) -> Dict[str, Any]:
    root = Path(target_dir).resolve()
    warnings = []
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() not in PREFLIGHT_EXTS:
                continue
            files_scanned += 1
            rel = str(fpath.relative_to(root))
            for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
                m = (
                    re.search(r"(?:VARCHAR|NVARCHAR|CHAR)\s*\(\s*(\d+)\s*\)", line, re.I)
                    or re.search(r"String\s*\(\s*(\d+)\s*\)", line)
                    or re.search(r"length\s*:\s*(\d+)", line)
                )
                if m and CRYPTO_FIELD_RE.search(line):
                    size = int(m.group(1))
                    if size < 4627:
                        warnings.append({
                            "file": rel,
                            "line": idx,
                            "type": "DB_COLUMN_TRUNCATION",
                            "configured_bytes": size,
                            "required_bytes": 4627,
                        })
                if re.search(r"res\.cookie\s*\(\s*['\"][^'\"]*(?:jwt|token|auth|session)[^'\"]*['\"]", line, re.I):
                    warnings.append({
                        "file": rel,
                        "line": idx,
                        "type": "COOKIE_4KB_LIMIT",
                        "configured_bytes": 4096,
                        "required_bytes": 4627,
                    })

    return {
        "root": str(root),
        "files_scanned": files_scanned,
        "total_warnings": len(warnings),
        "passed": len(warnings) == 0,
        "warnings": warnings,
    }


def run_bench(iterations: int = 100) -> Dict[str, Any]:
    payload = b"instant-pqc-benchmark-payload-2026"
    t0 = time.perf_counter()
    for _ in range(iterations):
        hashlib.sha3_256(payload).digest()
    sha3_ms = round((time.perf_counter() - t0) * 1000, 2)

    t1 = time.perf_counter()
    for _ in range(iterations):
        hashlib.sha384(payload).digest()
    sha384_ms = round((time.perf_counter() - t1) * 1000, 2)

    return {
        "iterations": iterations,
        "sha3_256_total_ms": sha3_ms,
        "sha384_total_ms": sha384_ms,
        "ml_dsa_65_sig_bytes": 3309,
        "ml_dsa_87_sig_bytes": 4627,
    }


def sign_artifact(file_path: str, mode: str = "hybrid") -> Dict[str, Any]:
    fpath = Path(file_path).resolve()
    data = fpath.read_bytes()
    sha3_256 = hashlib.sha3_256(data).hexdigest()
    sha384 = hashlib.sha384(data).hexdigest()

    manifest = {
        "tool": "Instant PQC Artifact Signer (Python)",
        "mode": mode,
        "pqcTargetAlgorithm": "ML-DSA-87 / LMS" if mode == "cnsa2" else "Ed25519+ML-DSA-65",
        "file": fpath.name,
        "sizeBytes": len(data),
        "digests": {"sha3_256": sha3_256, "sha384": sha384},
    }
    sig_path = Path(f"{fpath}.pqc-sig.json")
    sig_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return {"sig_path": str(sig_path), "manifest": manifest}


def verify_artifact_signature(file_path: str) -> Dict[str, Any]:
    fpath = Path(file_path).resolve()
    sig_path = Path(f"{fpath}.pqc-sig.json")
    manifest = json.loads(sig_path.read_text(encoding="utf-8"))
    actual = hashlib.sha3_256(fpath.read_bytes()).hexdigest()
    ok = hmac.compare_digest(actual, manifest["digests"]["sha3_256"])
    return {"verified": ok, "file": fpath.name, "pqcTargetAlgorithm": manifest["pqcTargetAlgorithm"]}


def build_dashboard_html(target_dir: str) -> str:
    scan = scan_project(target_dir)
    preflight = run_preflight(target_dir)
    rows = "".join(
        f"<tr><td>{f['severity']}</td><td>{f['file']}:{f['line']}</td><td>{f['current_algorithm']}</td><td>{f['recommended_pqc']}</td></tr>"
        for f in scan["findings"]
    )
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>Instant PQC Dashboard</title></head>"
        f"<body><h1>Instant PQC Dashboard</h1><p>Root: {scan['root']} | Findings: {scan['total_findings']} | Preflight Warnings: {preflight['total_warnings']}</p>"
        f"<table border='1'><tr><th>Severity</th><th>Location</th><th>Current</th><th>Recommended</th></tr>{rows}</table></body></html>"
    )
