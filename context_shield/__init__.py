"""ContextShield: deterministic, local-first untrusted-data sanitizer and prompt-injection defense."""

__version__ = "1.1.1"


class ContextShieldError(Exception):
    """Base error for ContextShield."""


class ContextShieldInputError(ContextShieldError):
    """Raised for malformed input, bad configuration, or unreadable files."""


from .rules import Finding, RULE_CATALOG, SEVERITY_ORDER, scan_text  # noqa: E402
from .sanitizer import (  # noqa: E402
    SanitizeOptions,
    sanitize_text,
    sanitize_batch,
    inspect_payload,
    verify_fence,
    ReceiptChain,
)

__all__ = [
    "__version__",
    "ContextShieldError",
    "ContextShieldInputError",
    "Finding",
    "RULE_CATALOG",
    "SEVERITY_ORDER",
    "scan_text",
    "SanitizeOptions",
    "sanitize_text",
    "sanitize_batch",
    "inspect_payload",
    "verify_fence",
    "ReceiptChain",
]
