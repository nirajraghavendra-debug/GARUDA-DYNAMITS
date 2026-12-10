"""auditchain: tamper-evident audit log (hash chain + signed checkpoints + anchors)."""
from .core import (
    GENESIS_HASH,
    AuditLog,
    Problem,
    TamperError,
    VerifyReport,
    canonical_json,
    compute_hash,
    format_anchor,
)
from .signing import ALGORITHMS, PublicKey, Signer, SigningError

__version__ = "1.0.0"
__all__ = [
    "AuditLog", "Signer", "PublicKey", "Problem", "VerifyReport", "TamperError", "SigningError",
    "canonical_json", "compute_hash", "format_anchor", "GENESIS_HASH", "ALGORITHMS", "__version__",
]
