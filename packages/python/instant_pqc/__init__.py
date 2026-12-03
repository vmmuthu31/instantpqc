"""Instant PQC - Single-command Post-Quantum Cryptography converter."""

from .scanner import scan_project
from .converter import convert_project, rollback_project

__version__ = "1.0.0"
__all__ = ["scan_project", "convert_project", "rollback_project", "__version__"]
