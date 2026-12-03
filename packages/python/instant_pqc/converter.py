import json
import re
import shutil
from pathlib import Path
from typing import Dict, Any
from .scanner import scan_project, IGNORED_DIRS, LANGUAGE_EXTENSIONS


def _backup_file(root: Path, fpath: Path) -> None:
    rel = fpath.relative_to(root)
    backup_path = root / ".instant-pqc-backup" / rel
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(fpath, backup_path)


def _transform_line(line: str, lang: str, mode: str):
    if "[Instant-PQC]" in line or "X25519MLKEM768" in line:
        return line, False

    kem = "ML-KEM-1024" if mode == "cnsa2" else ("X25519+ML-KEM-768" if mode != "strict" else "ML-KEM-768")
    py_hash = "sha384" if mode == "cnsa2" else "sha3_256"

    if lang == "python":
        if re.search(r"hashlib\.(?:md5|sha1)\s*\(", line):
            new_line = re.sub(r"hashlib\.(?:md5|sha1)\s*\(", f"hashlib.{py_hash}(", line)
            return f"{new_line}  # [Instant-PQC] Upgraded weak hash to {py_hash.upper()}", True
        if re.search(r"(?:rsa|ec|dsa|dh|x25519|ed25519)\.(?:generate_private_key|generate_parameters|X25519PrivateKey|Ed25519PrivateKey)|ssl\.(?:create_default_context|SSLContext)\s*\(", line):
            return f"{line}  # [Instant-PQC] Migrate to {kem} via instant_pqc_adapter", True

    if lang in ("javascript", "typescript"):
        if re.search(r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\)", line):
            new_line = re.sub(r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\)", "createHash('sha3-256')", line)
            return f"{new_line} // [Instant-PQC] Upgraded weak hash to SHA3-256", True
        if re.search(r"['\"]aes-128-(?:gcm|cbc|ctr)['\"]", line):
            new_line = re.sub(r"['\"]aes-128-(?:gcm|cbc|ctr)['\"]", "'aes-256-gcm'", line)
            return f"{new_line} // [Instant-PQC] Upgraded AES-128 -> AES-256-GCM", True
        if re.search(r"generateKeyPair(?:Sync)?\s*\(\s*['\"](?:rsa|ec|dsa|ed25519|x25519)['\"]|create(?:DiffieHellman|ECDH)\s*\(", line):
            return f"{line} // [Instant-PQC] Migrate to {kem}", True

    if lang in ("go", "rust", "java", "cpp"):
        if re.search(r"crypto/(?:rsa|ecdsa|elliptic|dsa)|&?tls\.Config\s*\{|RsaPrivateKey|KeyPairGenerator\.getInstance|RSA_generate_key|EVP_PKEY_RSA", line):
            return f"{line} // [Instant-PQC] Migrate to {kem}", True

    return line, False


def convert_project(target_dir: str, mode: str = "hybrid", dry_run: bool = False, no_backup: bool = False) -> Dict[str, Any]:
    scan_res = scan_project(target_dir)
    root = Path(scan_res["root"])
    modified_files = []

    for fpath in root.rglob("*"):
        if any(part in IGNORED_DIRS for part in fpath.parts):
            continue
        if not fpath.is_file():
            continue
        lang = LANGUAGE_EXTENSIONS.get(fpath.suffix.lower())
        if not lang or fpath.name.startswith("instant_pqc_adapter"):
            continue

        lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
        new_lines = []
        changes = 0
        for line in lines:
            updated, changed = _transform_line(line, lang, mode)
            if changed:
                changes += 1
            new_lines.append(updated)

        if changes > 0:
            if not dry_run:
                if not no_backup:
                    _backup_file(root, fpath)
                fpath.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
            modified_files.append({"file": str(fpath.relative_to(root)), "changes": changes})

    report = {
        "tool": "Instant PQC (Python)",
        "version": "1.0.0",
        "mode": mode,
        "dry_run": dry_run,
        "root": str(root),
        "languages": scan_res["languages"],
        "findings_before": scan_res["total_findings"],
        "modified_files": modified_files,
    }

    if not dry_run:
        (root / "pqc-manifest.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    return report


def rollback_project(target_dir: str) -> Dict[str, Any]:
    root = Path(target_dir).resolve()
    backup_dir = root / ".instant-pqc-backup"
    if not backup_dir.exists():
        raise FileNotFoundError(f"No backup directory found at {backup_dir}")

    restored = []
    for fpath in backup_dir.rglob("*"):
        if fpath.is_file():
            rel = fpath.relative_to(backup_dir)
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(fpath, dest)
            restored.append(str(rel))

    shutil.rmtree(backup_dir)
    manifest = root / "pqc-manifest.json"
    if manifest.exists():
        manifest.unlink()

    return {"root": str(root), "restored_files": restored}
