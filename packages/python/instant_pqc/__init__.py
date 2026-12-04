"""Instant PQC - Single-command Post-Quantum Cryptography converter."""

from .scanner import scan_project
from .converter import convert_project, rollback_project
from .extras import run_preflight, run_bench, sign_artifact, verify_artifact_signature

__version__ = "1.0.0"
__all__ = [
    "scan_project",
    "convert_project",
    "rollback_project",
    "run_preflight",
    "run_bench",
    "sign_artifact",
    "verify_artifact_signature",
    "__version__",
]
