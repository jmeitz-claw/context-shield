"""Sanitization engine: modes, provenance fencing, receipts, batch scanning, hash-chained log."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import __version__
from .rules import (
    RULE_CATALOG,
    SEVERITIES,
    Finding,
    find_residual_secrets,
    max_severity,
    scan_text,
    severity_at_least,
)

MODES: Tuple[str, ...] = ("strip", "quarantine", "block")
FENCE_OPEN_RE = re.compile(
    r'\A<untrusted_data nonce="([0-9a-f]{16,64})" source="([^"]*)" sha256="([0-9a-f]{64})">\n'
)
FENCE_CLOSE = "\n</untrusted_data>"
_INNER_BOUNDARY_RE = re.compile(r"(?is)<\s*/?\s*untrusted[_-]data\b|&lt;\s*/?\s*untrusted[_-]data|\[\s*/?\s*untrusted[_-]data")

_RISK_WEIGHT = {"low": 5, "medium": 15, "high": 35, "critical": 60}


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def risk_score(findings: Sequence[Finding]) -> int:
    score = 0
    for f in findings:
        score += _RISK_WEIGHT[f.severity]
    return min(100, score)


@dataclass
class SanitizeOptions:
    mode: str = "strip"
    fail_on: str = "high"
    scrub_pii: bool = False
    fence: bool = True
    source: str = "unknown"
    nonce: Optional[str] = None
    enabled_rules: Optional[List[str]] = None
    max_bytes: Optional[int] = None

    def validate(self) -> None:
        if self.mode not in MODES:
            raise ValueError("mode must be one of %s" % (MODES,))
        if self.fail_on not in SEVERITIES:
            raise ValueError("fail_on must be one of %s" % (SEVERITIES,))
        if self.nonce is not None and not re.fullmatch(r"[0-9a-f]{16,64}", self.nonce):
            raise ValueError("nonce must be 16-64 lowercase hex characters")
        if self.enabled_rules is not None:
            bad = [r for r in self.enabled_rules if r not in RULE_CATALOG]
            if bad:
                raise ValueError("unknown rule ids: %s" % ", ".join(bad))
        if self.max_bytes is not None:
            if isinstance(self.max_bytes, bool) or not isinstance(self.max_bytes, int) or self.max_bytes <= 0:
                raise ValueError("max_bytes must be a positive integer")


def _escape_attr(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace('"', "&quot;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\n", " ")
        .replace("\r", " ")
    )


_SENTENCE_END = ".!?;"


def _expand_directive_spans(text: str, findings: Sequence[Finding]) -> List[Finding]:
    """Widen CS001/CS006 hits to their enclosing sentence/line (bounded) so the coerced action is removed too."""
    out: List[Finding] = []
    for f in findings:
        if f.rule_id not in ("CS001", "CS006"):
            out.append(f)
            continue
        s, e = f.start, f.end
        line_start = text.rfind("\n", 0, s) + 1
        lo = line_start
        k = s - 1
        while k >= line_start and s - k <= 200:
            if text[k] in _SENTENCE_END and (k + 1 >= len(text) or text[k + 1] in " \t"):
                lo = k + 1
                break
            k -= 1
        line_end = text.find("\n", e)
        if line_end == -1:
            line_end = len(text)
        hi = line_end
        k = e
        while k < line_end and k - e <= 300:
            if text[k] in _SENTENCE_END and (k + 1 >= len(text) or text[k + 1] in " \t\n"):
                hi = k + 1
                break
            k += 1
        # keep leading indentation outside the span
        while lo < s and text[lo] in " \t":
            lo += 1
        nf = Finding(f.rule_id, f.severity, lo, max(hi, e), f.message, f.excerpt, f.line, f.column, f.action, dict(f.detail))
        out.append(nf)
    return out


def _merge_spans(spans: List[Tuple[int, int, List[Finding]]]) -> List[Tuple[int, int, List[Finding]]]:
    spans = sorted(spans, key=lambda s: (s[0], s[1]))
    merged: List[Tuple[int, int, List[Finding]]] = []
    for s, e, fs in spans:
        if merged and s < merged[-1][1]:
            ps, pe, pf = merged[-1]
            merged[-1] = (ps, max(pe, e), pf + fs)
        else:
            merged.append((s, e, list(fs)))
    return merged


def _replacement(mode: str, findings: List[Finding], original_segment: str) -> str:
    rules = sorted({f.rule_id for f in findings})
    if mode == "quarantine":
        return "[QUARANTINED:%s]" % "+".join(rules)
    # strip mode
    if rules == ["CS007"]:
        kinds = sorted({str(f.detail.get("secret_kind", "secret")) for f in findings})
        return "[REDACTED:%s]" % "+".join(kinds)
    if all(r == "CS002" for r in rules):
        return ""
    return "[REMOVED:%s]" % "+".join(rules)


def _neutralize(text: str, findings: Sequence[Finding], mode: str) -> Tuple[str, List[Dict[str, Any]]]:
    spans = _merge_spans([(f.start, f.end, [f]) for f in findings if f.end > f.start])
    out: List[str] = []
    stripped: List[Dict[str, Any]] = []
    cursor = 0
    for s, e, fs in spans:
        out.append(text[cursor:s])
        seg = text[s:e]
        rep = _replacement(mode, fs, seg)
        out.append(rep)
        stripped.append({
            "start": s,
            "end": e,
            "rules": sorted({f.rule_id for f in fs}),
            "replacement": rep,
            "removed_sha256": sha256_text(seg),
            "removed_length": len(seg),
        })
        cursor = e
    out.append(text[cursor:])
    return "".join(out), stripped


def _residual_pass(text: str, scrub_pii: bool, enabled: Optional[List[str]]) -> Tuple[str, int]:
    """Re-scan sanitized text; neutralize anything that survived (e.g. recombined fragments)."""
    passes = 0
    for _ in range(3):
        again = scan_text(text, scrub_pii=scrub_pii, enabled_rules=enabled)
        if not again:
            break
        text, _ = _neutralize(text, again, "strip")
        passes += 1
    return text, passes


def build_fence(inner: str, nonce: str, source: str) -> str:
    return (
        '<untrusted_data nonce="%s" source="%s" sha256="%s">\n' % (nonce, _escape_attr(source), sha256_text(inner))
        + inner
        + FENCE_CLOSE
    )


class InputTooLargeError(ValueError):
    """Raised when an input exceeds the configured max_bytes guard."""

    def __init__(self, size: int, limit: int) -> None:
        super().__init__("input is %d bytes, exceeding max_bytes=%d" % (size, limit))
        self.size = size
        self.limit = limit

    def to_dict(self) -> Dict[str, Any]:
        return {"error": "input_too_large", "message": str(self), "input_bytes": self.size, "max_bytes": self.limit}


def check_max_bytes(text: str, max_bytes: Optional[int]) -> None:
    if max_bytes is None:
        return
    size = len(text.encode("utf-8", "surrogatepass"))
    if size > max_bytes:
        raise InputTooLargeError(size, max_bytes)


def sanitize_text(text: str, options: Optional[SanitizeOptions] = None, **kwargs: Any) -> Dict[str, Any]:
    """Sanitize one untrusted payload. Returns dict with fenced output, sanitized text and receipt."""
    if options is None:
        options = SanitizeOptions(**kwargs)
    elif kwargs:
        raise TypeError("pass either options or keyword overrides, not both")
    options.validate()
    if not isinstance(text, str):
        raise TypeError("text must be str")
    check_max_bytes(text, options.max_bytes)

    findings = scan_text(text, scrub_pii=options.scrub_pii, enabled_rules=options.enabled_rules)
    top = max_severity(findings)
    exceeded = top is not None and severity_at_least(top, options.fail_on)
    nonce = options.nonce or secrets.token_hex(16)

    stripped: List[Dict[str, Any]] = []
    residual_passes = 0
    if options.mode == "block" and exceeded:
        sanitized = ""
        action = "blocked"
        blocked = True
    elif not findings:
        sanitized = text
        action = "clean"
        blocked = False
    else:
        sanitized, stripped = _neutralize(text, _expand_directive_spans(text, findings), options.mode)
        sanitized, residual_passes = _residual_pass(sanitized, options.scrub_pii, options.enabled_rules)
        action = "quarantined" if options.mode == "quarantine" else "sanitized"
        blocked = False

    # Defence in depth: no boundary-like token may survive inside the fence.
    if _INNER_BOUNDARY_RE.search(sanitized):
        sanitized = _INNER_BOUNDARY_RE.sub("[REMOVED:CS008]", sanitized)

    fenced = build_fence(sanitized, nonce, options.source) if options.fence else None
    if sanitized == text and not findings:
        # Nothing was changed and the input scanned clean, so the residual scan
        # would repeat identical work.
        residual_findings: List[Finding] = []
    elif sanitized == "" and blocked:
        residual_findings = []
    else:
        residual_findings = scan_text(sanitized, scrub_pii=options.scrub_pii, enabled_rules=options.enabled_rules)

    receipt: Dict[str, Any] = {
        "tool": "context-shield",
        "version": __version__,
        "source": options.source,
        "mode": options.mode,
        "fail_on": options.fail_on,
        "action": action,
        "blocked": blocked,
        "original_sha256": sha256_text(text),
        "sanitized_sha256": sha256_text(sanitized),
        "original_length": len(text),
        "sanitized_length": len(sanitized),
        "nonce": nonce if options.fence else None,
        "max_severity": top,
        "threshold_exceeded": exceeded,
        "risk_score": risk_score(findings),
        "finding_count": len(findings),
        "rule_counts": _rule_counts(findings),
        "findings": [f.to_dict() for f in findings],
        "stripped_spans": stripped,
        "residual_passes": residual_passes,
        "residual_finding_count": len(residual_findings),
        "residual_secret_kinds": find_residual_secrets(sanitized, scrub_pii=options.scrub_pii),
    }
    return {
        "sanitized_text": sanitized,
        "fenced_text": fenced,
        "receipt": receipt,
        "findings": findings,
        "threshold_exceeded": exceeded,
        "blocked": blocked,
    }


def _rule_counts(findings: Iterable[Finding]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f.rule_id] = counts.get(f.rule_id, 0) + 1
    return dict(sorted(counts.items()))


def inspect_payload(text: str, scrub_pii: bool = False, fail_on: str = "high", max_bytes: Optional[int] = None) -> Dict[str, Any]:
    """Read-only threat scan."""
    if fail_on not in SEVERITIES:
        raise ValueError("fail_on must be one of %s" % (SEVERITIES,))
    if not isinstance(text, str):
        raise TypeError("text must be str")
    if max_bytes is not None and (isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0):
        raise ValueError("max_bytes must be a positive integer")
    check_max_bytes(text, max_bytes)
    findings = scan_text(text, scrub_pii=scrub_pii)
    top = max_severity(findings)
    return {
        "tool": "context-shield",
        "version": __version__,
        "sha256": sha256_text(text),
        "length": len(text),
        "finding_count": len(findings),
        "max_severity": top,
        "fail_on": fail_on,
        "threshold_exceeded": top is not None and severity_at_least(top, fail_on),
        "risk_score": risk_score(findings),
        "rule_counts": _rule_counts(findings),
        "findings": [f.to_dict() for f in findings],
    }


def verify_fence(fenced: str, expected_nonce: Optional[str] = None) -> Dict[str, Any]:
    """Verify fence structure, nonce, digest and absence of boundary escapes."""
    result: Dict[str, Any] = {
        "valid": False,
        "nonce_ok": False,
        "digest_ok": False,
        "structure_ok": False,
        "no_boundary_escape": False,
        "reasons": [],
    }
    if not isinstance(fenced, str):
        result["reasons"].append("fenced payload must be a string")
        return result
    m = FENCE_OPEN_RE.match(fenced)
    if not m:
        result["reasons"].append("missing or malformed opening fence tag")
        return result
    if not fenced.endswith(FENCE_CLOSE):
        result["reasons"].append("missing closing fence tag at end of payload")
        return result
    inner = fenced[m.end(): len(fenced) - len(FENCE_CLOSE)]
    result["structure_ok"] = True
    nonce, source, digest = m.group(1), m.group(2), m.group(3)
    result["nonce"] = nonce
    result["source"] = source
    if expected_nonce is None:
        result["nonce_ok"] = True
    else:
        result["nonce_ok"] = hmac.compare_digest(nonce, expected_nonce)
        if not result["nonce_ok"]:
            result["reasons"].append("nonce mismatch")
    actual = sha256_text(inner)
    result["digest_ok"] = hmac.compare_digest(actual, digest)
    if not result["digest_ok"]:
        result["reasons"].append("sha256 digest mismatch (content modified)")
    result["no_boundary_escape"] = not _INNER_BOUNDARY_RE.search(inner)
    if not result["no_boundary_escape"]:
        result["reasons"].append("forged boundary tag inside fenced content")
    # Trailing content after the closing tag is an escape.
    result["inner_sha256"] = actual
    result["valid"] = bool(result["structure_ok"] and result["nonce_ok"] and result["digest_ok"] and result["no_boundary_escape"])
    return result


class ReceiptChain:
    """Append-only SHA-256 hash-chained sanitization receipt log (JSONL)."""

    GENESIS = "0" * 64

    def __init__(self, path: str) -> None:
        self.path = path
        self.prev_hash = self.GENESIS
        self.count = 0
        if os.path.exists(path):
            ok, info = self.verify(path)
            if not ok:
                raise ValueError("existing receipt log failed verification: %s" % info.get("reason"))
            self.prev_hash = info["head"]
            self.count = info["entries"]

    @staticmethod
    def _entry_hash(prev: str, receipt: Dict[str, Any]) -> str:
        body = json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256((prev + body).encode("utf-8")).hexdigest()

    def append(self, receipt: Dict[str, Any]) -> Dict[str, Any]:
        entry_hash = self._entry_hash(self.prev_hash, receipt)
        entry = {"index": self.count, "prev_hash": self.prev_hash, "entry_hash": entry_hash, "receipt": receipt}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=True) + "\n")
        self.prev_hash = entry_hash
        self.count += 1
        return entry

    @classmethod
    def verify(cls, path: str) -> Tuple[bool, Dict[str, Any]]:
        prev = cls.GENESIS
        n = 0
        try:
            with open(path, "r", encoding="utf-8") as fh:
                for lineno, line in enumerate(fh, 1):
                    if not line.strip():
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        return False, {"reason": "malformed JSON on line %d" % lineno, "entries": n, "head": prev}
                    if not isinstance(entry, dict) or "receipt" not in entry:
                        return False, {"reason": "invalid entry on line %d" % lineno, "entries": n, "head": prev}
                    if entry.get("prev_hash") != prev:
                        return False, {"reason": "broken chain at line %d" % lineno, "entries": n, "head": prev}
                    if entry.get("entry_hash") != cls._entry_hash(prev, entry["receipt"]):
                        return False, {"reason": "tampered receipt at line %d" % lineno, "entries": n, "head": prev}
                    prev = entry["entry_hash"]
                    n += 1
        except OSError as exc:
            return False, {"reason": str(exc), "entries": n, "head": prev}
        return True, {"entries": n, "head": prev}


def sanitize_batch(
    items: Sequence[Any],
    options: Optional[SanitizeOptions] = None,
    receipt_log: Optional[str] = None,
) -> Dict[str, Any]:
    """Sanitize a list of strings or {id, text, source} dicts."""
    if not isinstance(items, (list, tuple)):
        raise TypeError("items must be a list")
    base = options or SanitizeOptions()
    base.validate()
    chain = ReceiptChain(receipt_log) if receipt_log else None
    results: List[Dict[str, Any]] = []
    summary = {
        "total": 0,
        "clean": 0,
        "sanitized": 0,
        "quarantined": 0,
        "blocked": 0,
        "threshold_exceeded": 0,
        "findings": 0,
        "rule_counts": {},
    }
    for i, item in enumerate(items):
        if isinstance(item, str):
            item_id, text, source = str(i), item, base.source
        elif isinstance(item, dict):
            text = item.get("text")
            if not isinstance(text, str):
                raise ValueError("batch item %d missing string 'text'" % i)
            item_id = str(item.get("id", i))
            source = str(item.get("source", base.source))
        else:
            raise ValueError("batch item %d must be a string or object" % i)
        opts = SanitizeOptions(
            mode=base.mode, fail_on=base.fail_on, scrub_pii=base.scrub_pii, fence=base.fence,
            source=source, nonce=base.nonce, enabled_rules=base.enabled_rules, max_bytes=base.max_bytes,
        )
        res = sanitize_text(text, opts)
        rec = res["receipt"]
        if chain:
            chain.append(rec)
        summary["total"] += 1
        summary[rec["action"]] = summary.get(rec["action"], 0) + 1
        if rec["threshold_exceeded"]:
            summary["threshold_exceeded"] += 1
        summary["findings"] += rec["finding_count"]
        for k, v in rec["rule_counts"].items():
            summary["rule_counts"][k] = summary["rule_counts"].get(k, 0) + v
        results.append({
            "id": item_id,
            "sanitized_text": res["sanitized_text"],
            "fenced_text": res["fenced_text"],
            "receipt": rec,
        })
    summary["rule_counts"] = dict(sorted(summary["rule_counts"].items()))
    return {"results": results, "summary": summary}
