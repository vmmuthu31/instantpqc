import argparse
import json
import sys
from .scanner import scan_project
from .converter import convert_project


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


if __name__ == "__main__":
    main()
