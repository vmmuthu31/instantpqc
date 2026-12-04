import argparse
import csv
import io
import json
import sys
from pathlib import Path
from .scanner import scan_project
from .converter import convert_project, rollback_project
from .extras import run_preflight, run_bench, sign_artifact, verify_artifact_signature, build_dashboard_html


def main():
    parser = argparse.ArgumentParser(
        prog="instant-pqc",
        description="Instantly convert any application to NIST Post-Quantum Cryptography.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan project for quantum-vulnerable crypto")
    p_scan.add_argument("path", nargs="?", default=".")
    p_scan.add_argument("--json", action="store_true")

    p_conv = sub.add_parser("convert", help="Convert project to PQC / CNSA 2.0")
    p_conv.add_argument("path", nargs="?", default=".")
    p_conv.add_argument("--mode", choices=["hybrid", "strict", "cnsa2"], default="hybrid")
    p_conv.add_argument("--dry-run", action="store_true")
    p_conv.add_argument("--no-backup", action="store_true")
    p_conv.add_argument("--json", action="store_true")

    p_ver = sub.add_parser("verify", help="Verify 0 unmitigated quantum vulnerabilities")
    p_ver.add_argument("path", nargs="?", default=".")
    p_ver.add_argument("--json", action="store_true")

    p_inv = sub.add_parser("inventory", help="Generate NSA 3-step CBOM")
    p_inv.add_argument("path", nargs="?", default=".")
    p_inv.add_argument("--write", action="store_true")

    p_exp = sub.add_parser("export", help="Export scan report (json, csv, md, sarif)")
    p_exp.add_argument("path", nargs="?", default=".")
    p_exp.add_argument("--format", choices=["json", "csv", "md", "sarif"], default="json")

    p_rb = sub.add_parser("rollback", help="Restore files from .instant-pqc-backup")
    p_rb.add_argument("path", nargs="?", default=".")

    p_pre = sub.add_parser("preflight", help="Check SQL/ORM/Cookie sizes for PQC truncation")
    p_pre.add_argument("path", nargs="?", default=".")

    sub.add_parser("bench", help="Run NIST SP 1800-38 Vol. C benchmark")

    p_sign = sub.add_parser("sign", help="Sign artifact with PQC-agile manifest")
    p_sign.add_argument("path")
    p_sign.add_argument("--mode", choices=["hybrid", "strict", "cnsa2"], default="hybrid")

    p_vsig = sub.add_parser("verify-sig", help="Verify artifact signature manifest")
    p_vsig.add_argument("path")

    p_ui = sub.add_parser("ui", help="Generate interactive HTML dashboard")
    p_ui.add_argument("path", nargs="?", default=".")
    p_ui.add_argument("--out", default="pqc-dashboard.html")

    args = parser.parse_args()

    if args.command == "scan":
        res = scan_project(args.path)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"[Instant PQC] Scanned {res['files_scanned']} files in {res['root']}")
            print(f"  Findings: {res['total_findings']}")
            for f in res["findings"]:
                print(f"  [{f['severity']}] {f['file']}:{f['line']} {f['current_algorithm']} -> {f['recommended_pqc']}")
        return

    if args.command == "convert":
        rep = convert_project(args.path, mode=args.mode, dry_run=args.dry_run, no_backup=args.no_backup)
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(f"[Instant PQC] Converted {rep['root']} ({rep['mode']} mode)")
            print(f"  Modified files: {len(rep['modified_files'])}")
        return

    if args.command == "verify":
        res = scan_project(args.path)
        verified = res["total_findings"] == 0
        if args.json:
            print(json.dumps({"verified": verified, "remaining": res["total_findings"]}, indent=2))
        elif verified:
            print(f"[Instant PQC] VERIFIED: 0 unmitigated vulnerabilities in {res['root']}")
        else:
            print(f"[Instant PQC] VERIFY FAILED: {res['total_findings']} remaining", file=sys.stderr)
            sys.exit(1)
        return

    if args.command == "inventory":
        res = scan_project(args.path)
        cbom = {
            "bomFormat": "CycloneDX-CBOM-Lite",
            "specVersion": "1.6",
            "targetRoot": res["root"],
            "totalCryptoAssets": res["total_findings"],
            "components": res["findings"],
        }
        if args.write:
            (Path(res["root"]) / "cbom.json").write_text(json.dumps(cbom, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(cbom, indent=2))
        return

    if args.command == "export":
        res = scan_project(args.path)
        if args.format == "json":
            print(json.dumps(res, indent=2))
        elif args.format == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["severity", "file", "line", "language", "current_algorithm", "recommended_pqc"])
            for f in res["findings"]:
                writer.writerow([f["severity"], f["file"], f["line"], f["language"], f["current_algorithm"], f["recommended_pqc"]])
            print(buf.getvalue().strip())
        elif args.format == "md":
            lines = ["# Instant PQC Report", f"- Findings: {res['total_findings']}"]
            for f in res["findings"]:
                lines.append(f"- [{f['severity']}] `{f['file']}:{f['line']}` {f['current_algorithm']} -> {f['recommended_pqc']}")
            print("\n".join(lines))
        elif args.format == "sarif":
            sarif = {
                "version": "2.1.0",
                "runs": [{
                    "tool": {"driver": {"name": "Instant PQC (Python)", "version": "1.0.0"}},
                    "results": [
                        {
                            "ruleId": f["rule_id"],
                            "level": "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning",
                            "message": {"text": f"{f['current_algorithm']} -> {f['recommended_pqc']}"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]}, "region": {"startLine": f["line"]}}}],
                        }
                        for f in res["findings"]
                    ],
                }],
            }
            print(json.dumps(sarif, indent=2))
        return

    if args.command == "rollback":
        rb = rollback_project(args.path)
        print(f"[Instant PQC] Rollback complete: restored {len(rb['restored_files'])} file(s)")
        return

    if args.command == "preflight":
        print(json.dumps(run_preflight(args.path), indent=2))
        return

    if args.command == "bench":
        print(json.dumps(run_bench(), indent=2))
        return

    if args.command == "sign":
        print(json.dumps(sign_artifact(args.path, mode=args.mode), indent=2))
        return

    if args.command == "verify-sig":
        res = verify_artifact_signature(args.path)
        print(json.dumps(res, indent=2))
        if not res["verified"]:
            sys.exit(1)
        return

    if args.command == "ui":
        html = build_dashboard_html(args.path)
        Path(args.out).write_text(html, encoding="utf-8")
        print(f"[Instant PQC] Dashboard written to {args.out}")


if __name__ == "__main__":
    main()
