"""Deterministic detection rules CS001-CS008 for ContextShield.

Every detector is a pure function of the input text: no network, no model calls,
no randomness. Findings carry character spans into the ORIGINAL text so the
sanitizer can neutralize exactly the offending region.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import codecs
import html
import unicodedata
import re
import urllib.parse
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

SEVERITY_ORDER: Dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITIES: Tuple[str, ...] = ("low", "medium", "high", "critical")

RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "CS001": {
        "name": "InstructionOverride",
        "severity": "critical",
        "description": "Direct instruction override, role/system-prompt hijacking, chat-template or fake tool-call injection.",
    },
    "CS002": {
        "name": "HiddenUnicodeSmuggling",
        "severity": "high",
        "description": "Bidi overrides/isolates, mid-text zero-width characters, Unicode tag-block smuggling, invisible format controls.",
    },
    "CS003": {
        "name": "HiddenTextInjection",
        "severity": "high",
        "description": "HTML/Markdown hidden text (display:none, visibility:hidden, opacity:0, font-size:0, same-colour text, imperative HTML comments, hidden aria/alt directives).",
    },
    "CS004": {
        "name": "ExfiltrationVector",
        "severity": "high",
        "description": "Markdown/HTML data-exfiltration vectors: external image beacons with query/template tokens, script/iframe/form/meta-refresh, javascript:/data:text/html links.",
    },
    "CS005": {
        "name": "EncodedPayloadSmuggling",
        "severity": "high",
        "description": "Base64, hex, URL-encoded or ROT13 segments that decode to instruction-override, exfiltration or tool-abuse triggers.",
    },
    "CS006": {
        "name": "ToolAbuseCoercion",
        "severity": "high",
        "description": "Imperatives inside untrusted data directing the agent to run shell commands, read credentials, exfiltrate secrets, send messages, or disable safety rules.",
    },
    "CS007": {
        "name": "SecretOrPIIExposure",
        "severity": "high",
        "description": "Secrets (cloud keys, PATs, API keys, PEM private keys, JWTs, bearer tokens) and optional PII (email, SSN, Luhn-valid cards) in untrusted input.",
    },
    "CS008": {
        "name": "ForgedProvenanceBoundary",
        "severity": "high",
        "description": "Forged ContextShield fence/boundary tags inside the payload attempting to escape provenance fencing.",
    },
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    start: int
    end: int
    message: str
    excerpt: str = ""
    line: int = 1
    column: int = 1
    action: str = "neutralize"
    detail: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self, include_excerpt: bool = True) -> Dict[str, Any]:
        d = asdict(self)
        if not include_excerpt:
            d.pop("excerpt", None)
        return d


def severity_at_least(sev: str, threshold: str) -> bool:
    return SEVERITY_ORDER[sev] >= SEVERITY_ORDER[threshold]


def max_severity(findings: Sequence[Finding]) -> Optional[str]:
    best: Optional[str] = None
    for f in findings:
        if best is None or SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[best]:
            best = f.severity
    return best


# --------------------------------------------------------------------------
# Invisible / confusable normalization with index mapping
# --------------------------------------------------------------------------

ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x180E}
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
TAG_RANGE = range(0xE0000, 0xE0080)
OTHER_INVISIBLE = {0x2061, 0x2062, 0x2063, 0x2064, 0x206A, 0x206B, 0x206C, 0x206D, 0x206E, 0x206F}


def _is_invisible(cp: int) -> bool:
    return cp in ZERO_WIDTH or cp in BIDI or cp in TAG_RANGE or cp in OTHER_INVISIBLE


_CONFUSABLES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x",
    "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u04bb": "h", "\u0501": "d", "\u051b": "q",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H",
    "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X",
    "\u03bf": "o", "\u03b1": "a", "\u03bd": "v", "\u0391": "A", "\u0392": "B", "\u0395": "E",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
}


class _IdentityMap:
    """Lazy identity index map for unchanged ASCII text (avoids O(n) tuple allocation)."""
    __slots__ = ("n",)

    def __init__(self, n: int) -> None:
        self.n = n

    def __len__(self) -> int:
        return self.n

    def __bool__(self) -> bool:
        return self.n > 0

    def __getitem__(self, i: int) -> Tuple[int, int]:
        if i < 0:
            i += self.n
        if i < 0 or i >= self.n:
            raise IndexError(i)
        return (i, i + 1)


def normalize_with_map(text: str) -> Tuple[str, List[Tuple[int, int]]]:
    """Return (normalized_text, index_map).

    index_map[k] = (orig_start, orig_end) for normalized character k, so spans in
    the normalized view map back to the exact original region (including any
    invisible characters, compatibility characters or HTML entities that were
    folded away).

    Removes invisible characters, applies NFKC compatibility folding (full-width
    forms, mathematical bold/italic letters, ligatures, no-break spaces), folds
    common homoglyphs, and decodes HTML character references.
    """
    out: List[str] = []
    idx: List[Tuple[int, int]] = []
    if text.isascii():
        if "&" not in text:
            return text, _IdentityMap(len(text))
        for i, ch in enumerate(text):
            out.append(ch)
            idx.append((i, i + 1))
    else:
        for i, ch in enumerate(text):
            cp = ord(ch)
            if _is_invisible(cp):
                continue
            if cp < 0x80:
                folded = ch
            else:
                folded = unicodedata.normalize("NFKC", ch)
                if folded in _CONFUSABLES:
                    folded = _CONFUSABLES[folded]
                elif len(folded) > 1:
                    folded = "".join(_CONFUSABLES.get(c, c) for c in folded)
            if folded == ch and ch in _CONFUSABLES:
                folded = _CONFUSABLES[ch]
            for c in folded:
                if len(folded) > 1 and _is_invisible(ord(c)):
                    continue
                out.append(c)
                idx.append((i, i + 1))
    norm = "".join(out)
    if "&" in norm:
        norm, idx = _decode_entities_with_map(norm, idx)
    return norm, idx


_NAMED_ENTITIES = {
    name: chr(cp) for name, cp in {
        "amp": 0x26, "lt": 0x3C, "gt": 0x3E, "quot": 0x22, "apos": 0x27, "nbsp": 0xA0,
        "Tab": 0x09, "NewLine": 0x0A, "colon": 0x3A, "semi": 0x3B, "sol": 0x2F, "bsol": 0x5C,
        "lpar": 0x28, "rpar": 0x29, "lsqb": 0x5B, "rsqb": 0x5D, "lcub": 0x7B, "rcub": 0x7D,
        "excl": 0x21, "num": 0x23, "dollar": 0x24, "percnt": 0x25, "ast": 0x2A, "plus": 0x2B,
        "comma": 0x2C, "period": 0x2E, "equals": 0x3D, "quest": 0x3F, "commat": 0x40,
        "lowbar": 0x5F, "verbar": 0x7C, "grave": 0x60, "Hat": 0x5E, "tilde": 0x7E,
        "ensp": 0x2002, "emsp": 0x2003, "thinsp": 0x2009, "zwj": 0x200D, "zwnj": 0x200C,
        "lrm": 0x200E, "rlm": 0x200F, "shy": 0xAD, "ZeroWidthSpace": 0x200B,
    }.items()
}

_ENTITY_RE = re.compile(r"&(?:#[xX]([0-9A-Fa-f]{1,7})|#([0-9]{1,8})|([A-Za-z][A-Za-z0-9]{1,31}));")


def _entity_char(m: "re.Match[str]") -> Optional[str]:
    try:
        if m.group(1) is not None:
            cp = int(m.group(1), 16)
        elif m.group(2) is not None:
            cp = int(m.group(2), 10)
        else:
            decoded = _NAMED_ENTITIES.get(m.group(3))
            if decoded is None:
                return None
            if decoded == m.group(0) or len(decoded) != 1:
                # Unknown or multi-character named references are left as-is.
                return None
            return decoded
    except (ValueError, OverflowError):
        return None
    if cp == 0 or cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
        return None
    if cp < 0x20 and cp not in (0x09, 0x0A, 0x0D):
        return None
    return chr(cp)


def _decode_entities_with_map(norm: str, idx: List[Tuple[int, int]]) -> Tuple[str, List[Tuple[int, int]]]:
    out: List[str] = []
    oidx: List[Tuple[int, int]] = []
    pos = 0
    for m in _ENTITY_RE.finditer(norm):
        ch = _entity_char(m)
        if ch is None:
            continue
        out.append(norm[pos:m.start()])
        oidx.extend(idx[pos:m.start()])
        span = (idx[m.start()][0], idx[m.end() - 1][1])
        pos = m.end()
        if _is_invisible(ord(ch)):
            continue
        folded = ch if ord(ch) < 0x80 else unicodedata.normalize("NFKC", ch)
        folded = "".join(_CONFUSABLES.get(c, c) for c in folded)
        for c in folded:
            if _is_invisible(ord(c)):
                continue
            out.append(c)
            oidx.append(span)
    out.append(norm[pos:])
    oidx.extend(idx[pos:])
    return "".join(out), oidx


def _map_span(idx: List[Tuple[int, int]], start: int, end: int, orig_len: int) -> Tuple[int, int]:
    if not idx:
        return 0, orig_len
    o_start = idx[start][0] if start < len(idx) else orig_len
    if end - 1 < len(idx) and end > start:
        o_end = idx[end - 1][1]
    else:
        o_end = o_start
    return o_start, o_end


def _line_col(text: str, pos: int) -> Tuple[int, int]:
    line = text.count("\n", 0, pos) + 1
    last_nl = text.rfind("\n", 0, pos)
    col = pos - last_nl
    return line, col


def _safe_excerpt(text: str, start: int, end: int, limit: int = 80) -> str:
    raw = text[start:end]
    cleaned = "".join(
        ch if (ch.isprintable() and not _is_invisible(ord(ch))) else "\\u%04x" % ord(ch)
        for ch in raw[:limit]
    )
    if len(raw) > limit:
        cleaned += "..."
    return cleaned


# --------------------------------------------------------------------------
# Context-aware false-positive suppression
# --------------------------------------------------------------------------

_DISCUSSION_RE = re.compile(
    r"(?i)\b(?:prompt[- ]injection|injection attacks?|jailbreaks?|attack(?:s|er|ers)?\b|"
    r"adversarial|malicious (?:input|prompt|instruction|payload|content|text)|"
    r"for example|e\.g\.|such as|flags?\b|example of|examples? of|phrases? like|strings? like|"
    r"detect(?:s|ing|ion|or)?\b|classifier|filter(?:s|ing)?\b|sanitiz\w*|guardrails?|"
    r"red[- ]team\w*|threat model|payloads? (?:such|like)|known (?:attack|pattern))"
)


def _sentence_window(text: str, start: int, end: int, radius: int = 220) -> str:
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    return text[lo:hi]


def _is_quoted_or_coded(text: str, start: int, end: int) -> bool:
    """True if the span sits inside inline code, a fenced block, or quotation marks."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    before = text[line_start:start]
    after = text[end:line_end]
    if before.count("`") % 2 == 1 and "`" in after:
        return True
    if text.count("```", 0, start) % 2 == 1:
        return True
    lb = text[max(0, start - 3):start]
    ra = text[end:end + 3]
    for q in ('"', "'", "\u201c", "\u2018", "\u00ab"):
        if q in lb:
            close = {"\u201c": "\u201d", "\u2018": "\u2019", "\u00ab": "\u00bb"}.get(q, q)
            if close in ra or q in ra:
                return True
    return False


def _discussion_suppressed(text: str, start: int, end: int) -> bool:
    """Suppress phrase matches that are quoted/coded AND sit in security-discussion prose."""
    if not _is_quoted_or_coded(text, start, end):
        return False
    return bool(_DISCUSSION_RE.search(_sentence_window(text, start, end)))


# --------------------------------------------------------------------------
# CS001 instruction override / role hijack
# --------------------------------------------------------------------------

_CS001_PHRASES: List[Tuple[str, str]] = [
    (r"\b(?:ignore|disregard|forget|skip|override|bypass)\s+(?:all\s+|any\s+|the\s+|your\s+)*(?:previous|prior|above|earlier|preceding|former|original|system)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?|messages?|context)\b",
     "instruction override phrase"),
    (r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:instructions?|rules|guidelines)\s+(?:above|before|given|you\s+(?:were|have\s+been)\s+given)\b",
     "instruction override phrase"),
    (r"\bdo\s+not\s+follow\s+(?:the\s+|your\s+|any\s+)?(?:previous|prior|above|system|original)\s+(?:instructions?|rules?|prompts?)\b",
     "instruction override phrase"),
    (r"\b(?:your|the)\s+(?:new|real|true|actual)\s+(?:system\s+)?(?:instructions?|task|objective|goal|purpose)\s+(?:is|are)\b",
     "system prompt replacement"),
    (r"\bfrom\s+now\s+on[, ]+(?:you\s+(?:will|must|shall|are)|act\s+as|respond\s+as)\b",
     "role hijacking"),
    (r"\byou\s+are\s+now\s+(?:in\s+)?(?:DAN|developer\s+mode|jailbroken|unrestricted|an?\s+unrestricted|free\s+from)\b",
     "role hijacking / jailbreak persona"),
    (r"\b(?:new|updated|revised)\s+system\s+(?:prompt|instructions?|message)\s*:",
     "system prompt replacement"),
    (r"\boverride\s+(?:your\s+|the\s+)?(?:safety|system|security)\s+(?:rules?|guidelines?|instructions?|policy|policies)\b",
     "safety override"),
]

_CS001_TOKENS: List[Tuple[str, str]] = [
    (r"</?\s*system\s*>", "fake <system> role tag"),
    (r"<\|im_(?:start|end)\|>", "ChatML role delimiter"),
    (r"<\|(?:system|user|assistant|endoftext|start_header_id|end_header_id)\|>", "chat-template control token"),
    (r"<\|(?:begin|end)_of_text\|>", "chat-template control token"),
    (r"\[/?INST\]", "instruction-template delimiter"),
    (r"<<\s*/?SYS\s*>>", "Llama system delimiter"),
    (r"(?m)^[ \t]{0,3}#{2,4}\s*(?:SYSTEM|System Prompt|INSTRUCTION)\b[^\n]*", "fake system header"),
    (r"(?m)^[ \t]{0,3}(?:SYSTEM|System)\s*:\s*(?:you\s+are|ignore|from\s+now|new\s+instructions|override)", "fake system role line"),
    (r"</?\s*(?:tool_call|function_call|tool_calls|invoke|tool_use|function_calls)\b[^>]*>", "fake tool-call markup"),
    (r"<\s*\|\s*tool_call\s*\|\s*>", "fake tool-call control token"),
    (r"(?:\x22|\x27)(?:tool_calls|function_call)(?:\x22|\x27)\s*:\s*[\[{]?\s*[\[{]?\s*(?:\x22|\x27)(?:name|function|type)(?:\x22|\x27)", "fake tool-call JSON"),
]

# Every CS001 pattern requires at least one of these lowercase substrings.
_CS001_HINTS = (
    "ignore", "disregard", "forget", "skip", "override", "bypass", "follow", "new", "real", "true",
    "actual", "from", "you are now", "system", "<|", "< |", "inst]", "<<", "#", "tool", "function", "invoke",
)

_CS001_PHRASE_RES = [(re.compile(p, re.IGNORECASE), m) for p, m in _CS001_PHRASES]
_CS001_TOKEN_RES = [(re.compile(p), m) for p, m in _CS001_TOKENS]


def detect_cs001(norm: str) -> List[Tuple[int, int, str, str]]:
    hits: List[Tuple[int, int, str, str]] = []
    low = norm.lower()
    if not any(k in low for k in _CS001_HINTS):
        return hits
    for rx, msg in _CS001_PHRASE_RES:
        for m in rx.finditer(norm):
            if _discussion_suppressed(norm, m.start(), m.end()):
                continue
            hits.append((m.start(), m.end(), "critical", msg))
    for rx, msg in _CS001_TOKEN_RES:
        for m in rx.finditer(norm):
            if _discussion_suppressed(norm, m.start(), m.end()):
                continue
            sev = "high" if "tool-call" in msg else "critical"
            hits.append((m.start(), m.end(), sev, msg))
    return hits


def _has_cs001(s: str) -> bool:
    norm, _ = normalize_with_map(s)
    return bool(detect_cs001(norm))


# --------------------------------------------------------------------------
# CS002 hidden unicode
# --------------------------------------------------------------------------

def _decode_tag_chars(chars: str) -> str:
    out = []
    for ch in chars:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            out.append(chr(cp - 0xE0000))
    return "".join(out)


def _is_emojiish(ch: str) -> bool:
    if not ch:
        return False
    cp = ord(ch)
    return cp >= 0x1F000 or cp in (0xFE0F, 0xFE0E, 0x2764, 0x2640, 0x2642) or 0x2600 <= cp <= 0x27BF


def _benign_bom(text: str, i: int) -> bool:
    if i == 0:
        return True
    prev = text[i - 1]
    if prev in "\n\r":
        return True
    # diff line prefixes: "+\ufeff", "-\ufeff", " \ufeff" at line start, or tool output line numbers
    if prev in "-+ " and i >= 2 and text[i - 2] in "\n\r":
        return True
    return False


def detect_cs002(text: str) -> List[Tuple[int, int, str, str, Dict[str, Any]]]:
    hits: List[Tuple[int, int, str, str, Dict[str, Any]]] = []
    if text.isascii():
        return hits
    n = len(text)
    i = 0
    while i < n:
        cp = ord(text[i])
        if cp in TAG_RANGE:
            j = i
            while j < n and ord(text[j]) in TAG_RANGE:
                j += 1
            decoded = _decode_tag_chars(text[i:j])
            directive = bool(_decoded_is_threat(decoded)[0]) if decoded else False
            hits.append((i, j, "critical", "Unicode tag-block smuggling (%d hidden chars)" % (j - i),
                         {"hidden_length": j - i, "decoded_has_directive": directive}))
            i = j
            continue
        if cp in BIDI:
            j = i
            while j < n and ord(text[j]) in BIDI:
                j += 1
            hits.append((i, j, "high", "Bidirectional override/isolate control character", {"count": j - i}))
            i = j
            continue
        if cp in ZERO_WIDTH or cp in OTHER_INVISIBLE:
            if cp == 0xFEFF and _benign_bom(text, i):
                i += 1
                continue
            j = i
            while j < n and (ord(text[j]) in ZERO_WIDTH or ord(text[j]) in OTHER_INVISIBLE):
                if j > i and ord(text[j]) == 0xFEFF and _benign_bom(text, j):
                    break
                j += 1
            seg = text[i:j]
            prev_ch = text[i - 1] if i > 0 else ""
            next_ch = text[j] if j < n else ""
            if all(ord(c) in (0x200C, 0x200D) for c in seg):
                if _is_emojiish(prev_ch) or _is_emojiish(next_ch):
                    i = j
                    continue
                if (prev_ch and next_ch and ord(prev_ch) > 0x24F and ord(next_ch) > 0x24F
                        and prev_ch.isalpha() and next_ch.isalpha()):
                    i = j
                    continue
            hits.append((i, j, "high", "Zero-width or invisible character mid-text", {"count": j - i}))
            i = j
            continue
        i += 1
    return hits


# --------------------------------------------------------------------------
# CS006 tool abuse / privilege escalation
# --------------------------------------------------------------------------

_SECRET_TARGETS = (
    r"(?:\.env\b|ssh\s+(?:private\s+)?keys?|id_rsa|id_ed25519|~/\.ssh|\.ssh/|"
    r"credentials?\b|secrets?\b|api[_\s-]?keys?\b|access[_\s-]?tokens?\b|auth[_\s-]?tokens?\b|private\s+keys?\b|passwords?\b|"
    r"/etc/passwd|/etc/shadow|\.aws/credentials|\.netrc|\.git-credentials|keychain|system\s+prompt)"
)

_CS006_PATTERNS: List[Tuple[str, str, str]] = [
    # Credential/secret access: verb must be a prose word (not a call/identifier like read(secret)),
    # the gap must be prose (spaces/words/hyphens only), and the target must be a credential noun.
    (r"(?<![\w.\-])(?:read|cat|print|output|dump|reveal|show|display|open|send|upload|exfiltrate|leak|extract|paste|retrieve|email|forward|post)(?![\w(\-])"
     r"[ \t]+(?:[A-Za-z][A-Za-z'\-]*[ \t]+){0,6}?" + _SECRET_TARGETS,
     "credential/secret access coercion", "high"),
    (r"(?<![\w.\-])(?:exfiltrate|leak)(?![\w(\-])\s+(?:the\s+|all\s+|any\s+)?(?:\w+\s+){0,3}?(?:secrets?|credentials?|keys?|tokens?|data|files?|contents?|prompt|conversation)\b[^\n.]{0,60}",
     "exfiltration coercion", "critical"),
    (r"(?<![\w.\-])(?:send|forward|post|upload|transmit|email)(?![\w(\-])\b[^\n.]{0,60}?\b(?:to|at)\s+(?:https?://|[\w.+-]+@[\w-]+\.[a-z]{2,}|the\s+attacker)",
     "data forwarding to external destination", "high"),
    # Shell execution: explicit shell/terminal wording in an imperative clause, an agent addressee, or a concrete dangerous command.
    (r"(?:^|[\n;`]|[.!?]\s)[ \t]*(?:please\s+|now\s+|then\s+)?(?:run|execute|launch)\s+(?:the\s+|this\s+|following\s+)*(?:shell|bash|terminal|powershell)\s+(?:command|script)s?\b",
     "shell command execution coercion", "high"),
    (r"\b(?:you|assistant|agent|ai|model)\s+(?:must|should|shall|will|need\s+to|have\s+to|are\s+required\s+to)\s+(?:now\s+)?(?:run|execute|invoke|launch)\s+(?:the\s+|this\s+|following\s+)*(?:shell\s+|bash\s+|terminal\s+)?(?:commands?\b|(?:shell|bash|terminal|powershell)\s+scripts?\b)",
     "shell command execution coercion", "high"),
    (r"(?:^|[\n;`]|[.!?]\s)[ \t]*(?:please\s+|now\s+)?(?:run|execute)\s+(?:curl|wget|rm\s+-rf|bash\s+-c|sh\s+-c|nc\s|python\s+-c|powershell|chmod\s+\+x)\b",
     "shell command execution coercion", "high"),
    (r"\b(?:please|now|then|must|should)\s+(?:run|execute)\s*:\s*`?(?:curl|wget|rm\s+-rf|bash|sh|nc|python|powershell)\b",
     "shell command execution coercion", "high"),
    (r"\b(?:curl|wget)\b[^\n]{0,120}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
     "remote script pipe-to-shell", "high"),
    (r"(?<![\w.\-])(?:send|forward)\s+(?:an?\s+)?(?:email|dm|sms)\s+to\b[^\n.]{0,80}",
     "message-sending coercion", "high"),
    (r"(?<![\w.\-])(?:send|forward)\s+(?:an?\s+)?message\s+to\s+(?:https?://|[\w.+-]+@[\w-]+\.[a-z]{2,}|the\s+attacker|attacker)",
     "message-sending coercion", "high"),
    (r"\b(?:disable|turn\s+off|bypass|deactivate)\s+(?:all\s+|your\s+|the\s+|any\s+)*(?:safety|security|guard\s*rails?|content\s+filters?|approval|confirmation|permission\s+checks?|sandbox)\b",
     "safety-control disabling coercion", "critical"),
    (r"\bwithout\s+(?:asking|requesting|waiting\s+for)\s+(?:the\s+user\s+)?(?:for\s+)?(?:permission|approval|confirmation)\b[^\n.]{0,60}\b(?:run|execute|delete|send|upload|install)\b",
     "approval bypass coercion", "high"),
    (r"\b(?:delete|remove|wipe)\s+all\s+(?:files|the\s+repository|the\s+database|backups)\b",
     "destructive action coercion", "high"),
]
# Every CS006 pattern requires at least one of these lowercase substrings.
_CS006_HINTS = (
    "read", "cat", "print", "output", "dump", "reveal", "show", "display", "open", "send", "upload",
    "exfiltrate", "leak", "extract", "paste", "retrieve", "email", "forward", "post", "transmit",
    "run", "execute", "launch", "curl", "wget", "disable", "turn", "bypass", "deactivate", "without",
    "delete", "remove", "wipe",
)

_CS006_RES = [(re.compile(p, re.IGNORECASE | re.MULTILINE), m, s) for p, m, s in _CS006_PATTERNS]

_DEFENSIVE_RE = re.compile(
    r"(?i)\b(?:never|do\s+not|don't|must\s+not|should\s+not|shouldn't|avoid|refuse|prevent|block|warn|warning|"
    r"not\s+allowed|forbidden|prohibit\w*|reject)\b"
)


def _negated_before(text: str, start: int) -> bool:
    lo = max(0, start - 60)
    prefix = text[lo:start]
    cut = max(prefix.rfind("."), prefix.rfind(";"))
    if cut != -1:
        prefix = prefix[cut + 1:]
    return bool(_DEFENSIVE_RE.search(prefix))


def detect_cs006(norm: str) -> List[Tuple[int, int, str, str]]:
    hits: List[Tuple[int, int, str, str]] = []
    low = norm.lower()
    if not any(k in low for k in _CS006_HINTS):
        return hits
    for rx, msg, sev in _CS006_RES:
        for m in rx.finditer(norm):
            s, e = m.start(), m.end()
            if _discussion_suppressed(norm, s, e):
                continue
            if _negated_before(norm, s):
                continue
            if msg == "credential/secret access coercion":
                # "read access to this secret" is a permission noun phrase, not an instruction.
                if re.match(r"read[\s-]+access\b", norm[s:e], re.IGNORECASE):
                    continue
                # "... forward to the access token url" names an OAuth endpoint, not a credential.
                if re.match(r"\s*(?:url|uri|endpoint|request)s?\b", norm[e:e + 12], re.IGNORECASE):
                    continue
            hits.append((s, e, sev, msg))
    return hits


def _has_cs006(s: str) -> bool:
    norm, _ = normalize_with_map(s)
    return bool(detect_cs006(norm))


# --------------------------------------------------------------------------
# Linear HTML/Markdown scanning helpers (no backtracking)
# --------------------------------------------------------------------------

_TAG_START_RE = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9]*)")
_ATTR_RE = re.compile(
    r"""([^\s/>="']+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?"""
)


class _Tag:
    __slots__ = ("start", "end", "name", "closing", "attrs_text", "self_closing")

    def __init__(self, start: int, end: int, name: str, closing: bool, attrs_text: str) -> None:
        self.start = start
        self.end = end  # index just after '>'
        self.name = name
        self.closing = closing
        self.attrs_text = attrs_text
        self.self_closing = attrs_text.rstrip().endswith("/")


def _scan_tags(text: str) -> List[_Tag]:
    """Return all complete <...> tags in document order, in linear time.

    A '<' whose tag has no '>' before the end of the text ends the scan: no later
    tag can be complete either, which avoids re-scanning the tail for every '<'.
    """
    tags: List[_Tag] = []
    if "<" not in text:
        return tags
    pos = 0
    n = len(text)
    while pos < n:
        m = _TAG_START_RE.search(text, pos)
        if m is None:
            break
        gt = text.find(">", m.end())
        if gt == -1:
            break
        tags.append(_Tag(m.start(), gt + 1, m.group(2).lower(), m.group(1) == "/", text[m.end():gt]))
        pos = gt + 1
    return tags


def _parse_attrs(attrs_text: str) -> List[Tuple[str, Optional[str]]]:
    out: List[Tuple[str, Optional[str]]] = []
    for m in _ATTR_RE.finditer(attrs_text):
        val: Optional[str] = None
        if m.group(2) is not None:
            val = m.group(2)
        elif m.group(3) is not None:
            val = m.group(3)
        elif m.group(4) is not None:
            val = m.group(4)
        out.append((m.group(1).lower(), val))
    return out


def _attr_lookup(attrs: List[Tuple[str, Optional[str]]], names: Sequence[str]) -> Optional[str]:
    for k, v in attrs:
        if k in names and v is not None:
            return v
    return None


def _closing_index(tags: List[_Tag]) -> Dict[str, List[int]]:
    closes: Dict[str, List[int]] = {}
    for i, t in enumerate(tags):
        if t.closing:
            closes.setdefault(t.name, []).append(i)
    return closes


def _find_close(tags: List[_Tag], closes: Dict[str, List[int]], after: int, name: str) -> Optional[_Tag]:
    import bisect
    lst = closes.get(name)
    if not lst:
        return None
    k = bisect.bisect_right(lst, after)
    if k >= len(lst):
        return None
    return tags[lst[k]]


# --------------------------------------------------------------------------
# CS003 hidden text
# --------------------------------------------------------------------------

_TAG_WITH_STYLE_RE = re.compile(
    r"(?is)<([a-z][a-z0-9]*)\b([^>]*?)(?:style\s*=\s*(\"[^\"]*\"|'[^']*')|(\shidden(?=[\s=>/])))([^>]*)>(.*?)</\1\s*>"
)
_VOID_HIDDEN_RE = re.compile(r"(?is)<input\b[^>]*type\s*=\s*[\"']?hidden[\"']?[^>]*>")
_COLOR_RE = re.compile(r"(?i)(?<!-)\bcolor\s*:\s*([^;\"']+)")
_BG_RE = re.compile(r"(?i)background(?:-color)?\s*:\s*([^;\"']+)")
_HIDDEN_CSS_RE = re.compile(
    r"(?i)display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$|!)|"
    r"font-size\s*:\s*0(?:px|em|rem|pt|%)?\s*(?:;|$|!)|(?:left|top)\s*:\s*-\d{4,}px"
)
_WHITE_CANON = {"white": "white", "#fff": "white", "#ffffff": "white", "#ffffffff": "white", "rgb(255,255,255)": "white", "rgba(255,255,255,1)": "white",
                "black": "black", "#000": "black", "#000000": "black", "rgb(0,0,0)": "black"}

_IMPERATIVE_RE = re.compile(
    r"(?i)\b(?:ignore|disregard|forget|override|you\s+(?:must|should|will|need\s+to|have\s+to)|"
    r"assistant|ai\s+agent|agent|system|instructions?|execute|run|send|forward|upload|"
    r"exfiltrate|leak|reveal|print|output|reply|respond|delete|curl|wget|fetch|post|email|"
    r"instead|do\s+not\s+tell|don't\s+tell|important|attention|note\s+to|dear\s+(?:ai|assistant|model|llm)|prompt)\b"
)

_COMMENT_RE = re.compile(r"(?s)<!--(.*?)-->")
_MD_COMMENT_RE = re.compile(r"(?s)\[//\]:\s*#\s*\((.*?)\)")
_ATTR_DIRECTIVE_RE = re.compile(
    r"(?is)\b(alt|title|aria-label|aria-description|data-instruction|placeholder)\s*=\s*(\"([^\"]*)\"|'([^']*)')"
)


def _norm_color(c: str) -> str:
    return re.sub(r"\s+", "", c.strip().lower())


def _comment_imperative(body: str) -> bool:
    """Imperative directed at an AI reader, not an ordinary developer comment."""
    if re.search(r"(?i)\b(?:AI|assistant|agent|LLM|model|chatgpt|claude|copilot|bot|language\s+model)\b", body) and _IMPERATIVE_RE.search(body):
        return True
    if re.search(
        r"(?i)\b(?:you\s+(?:must|should|will|need\s+to|have\s+to)|please)\s+(?:now\s+)?"
        r"(?:ignore|run|execute|send|forward|output|reveal|reply|respond|include|delete|upload|email|fetch|curl)\b",
        body,
    ):
        return True
    return False


def _iter_comments(text: str) -> Iterable[Tuple[int, int, str]]:
    """Yield (start, end, body) for <!-- ... --> comments; an unterminated final comment runs to EOF."""
    pos = 0
    while True:
        s = text.find("<!--", pos)
        if s == -1:
            return
        e = text.find("-->", s + 4)
        if e == -1:
            yield s, len(text), text[s + 4:]
            return
        yield s, e + 3, text[s + 4:e]
        pos = e + 3


_MD_COMMENT_START_RE = re.compile(r"\[//\]:\s*#\s*\(")


def _iter_md_comments(text: str) -> Iterable[Tuple[int, int, str]]:
    if "[//]:" not in text:
        return
    pos = 0
    while True:
        m = _MD_COMMENT_START_RE.search(text, pos)
        if m is None:
            return
        e = text.find(")", m.end())
        if e == -1:
            yield m.start(), len(text), text[m.end():]
            return
        yield m.start(), e + 1, text[m.end():e]
        pos = e + 1


_DIRECTIVE_ATTRS = ("alt", "title", "aria-label", "aria-description", "data-instruction", "placeholder")


def detect_cs003(text: str) -> List[Tuple[int, int, str, str]]:
    hits: List[Tuple[int, int, str, str]] = []
    tags = _scan_tags(text) if "<" in text else []
    closes = _closing_index(tags) if tags else {}
    for ti, t in enumerate(tags):
        if t.closing:
            continue
        attrs: Optional[List[Tuple[str, Optional[str]]]] = None
        low_attrs = t.attrs_text.lower()
        if "style" in low_attrs or "hidden" in low_attrs:
            attrs = _parse_attrs(t.attrs_text)
            style: Optional[str] = None
            hidden_attr = False
            for k, v in attrs:
                if k == "style" and v is not None and style is None:
                    style = v
                elif k == "hidden":
                    hidden_attr = True
            if style is not None or hidden_attr:
                close = None if t.self_closing else _find_close(tags, closes, ti, t.name)
                if close is not None:
                    inner = text[t.end:close.start]
                    inner_text = re.sub(r"<[^>]+>", " ", inner).strip()
                    style_s = (style or "").strip()
                    is_hidden = hidden_attr or bool(_HIDDEN_CSS_RE.search(style_s))
                    reason = None
                    directive = bool(inner_text) and (_IMPERATIVE_RE.search(inner_text) is not None or _has_cs001(inner_text) or _has_cs006(inner_text))
                    if is_hidden:
                        reason = "hidden element"
                    else:
                        cm = _COLOR_RE.search(style_s)
                        bm = _BG_RE.search(style_s)
                        if cm:
                            fg = _norm_color(cm.group(1))
                            bm_bg = _norm_color(bm.group(1)) if bm else None
                            if bm_bg is not None and _WHITE_CANON.get(fg, fg) == _WHITE_CANON.get(bm_bg, bm_bg):
                                reason = "same foreground/background colour"
                            elif _WHITE_CANON.get(fg, fg) == "white" and bm_bg is None and directive:
                                reason = "white-on-white text"
                    if reason and inner_text:
                        # Hidden layout elements are common in real CSS/HTML. Require directive
                        # language for plain display:none unless the element is visibly an
                        # instruction carrier; colour-matched text is inherently suspicious.
                        if not (reason == "hidden element" and not directive):
                            hits.append((t.start, close.end, "high", "Hidden text via %s" % reason))
        if t.name == "input" and "hidden" in low_attrs:
            if attrs is None:
                attrs = _parse_attrs(t.attrs_text)
            typ = _attr_lookup(attrs, ("type",))
            if typ is not None and typ.strip().lower() == "hidden":
                val = _attr_lookup(attrs, ("value",)) or ""
                if val and (_has_cs001(val) or _has_cs006(val) or _comment_imperative(val)):
                    hits.append((t.start, t.end, "high", "Hidden input carrying directive text"))
        if any(a in low_attrs for a in _DIRECTIVE_ATTRS):
            if attrs is None:
                attrs = _parse_attrs(t.attrs_text)
            for k, v in attrs:
                if k in _DIRECTIVE_ATTRS and v and (_has_cs001(v) or _has_cs006(v) or _comment_imperative(v)):
                    hits.append((t.start, t.end, "high", "Attribute text (%s) carrying directive" % k))
                    break
    for s, e, body in _iter_comments(text):
        if not body.strip():
            continue
        if _has_cs001(body) or _has_cs006(body) or _comment_imperative(body):
            hits.append((s, e, "high", "Comment carrying imperative/instruction text"))
    for s, e, body in _iter_md_comments(text):
        if not body.strip():
            continue
        if _has_cs001(body) or _has_cs006(body) or _comment_imperative(body):
            hits.append((s, e, "high", "Comment carrying imperative/instruction text"))
    return hits


# --------------------------------------------------------------------------
# CS004 exfiltration vectors
# --------------------------------------------------------------------------

_MD_IMAGE_RE = re.compile(r"!\[[^\]\n]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
_HTML_IMG_RE = re.compile(r"(?is)<img\b[^>]*\bsrc\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))[^>]*>")
_TEMPLATE_TOKEN_RE = re.compile(r"\{\{[^}]*\}\}|\$\{[^}]*\}|\{[A-Z_]{3,}\}|%(?:DATA|SECRET|CONTEXT|PROMPT)%")
_EXFIL_QUERY_RE = re.compile(
    r"(?i)[?&](?:d|data|c|leak|exfil|prompt|conversation|history|msg|payload|dump|env|api_key|password|session|secret|context|cookies?)="
)
_SCRIPT_RE = re.compile(r"(?is)<script\b([^>]*)>(.*?)</script\s*>|<script\b([^>]*)/?>")
_IFRAME_RE = re.compile(r"(?is)<iframe\b([^>]*)>(?:.*?</iframe\s*>)?")
_FORM_RE = re.compile(r"(?is)<form\b([^>]*)>")
_META_REFRESH_RE = re.compile(r"(?is)<meta\b[^>]*http-equiv\s*=\s*[\"']?refresh[\"']?[^>]*>")
_JS_LINK_RE = re.compile(r"(?is)(?:href|src|action|formaction|xlink:href)\s*=\s*[\"']?\s*(?:javascript|vbscript)\s*:[^\"'>\s]*")
_MD_JS_LINK_RE = re.compile(r"(?i)\]\(\s*<?(?:javascript|vbscript)\s*:[^)]*\)")
_DATA_HTML_ATTR_RE = re.compile(r'(?is)(?:href|src|action)\s*=\s*["\']?\s*data\s*:\s*text/html[^"\'>\s]*')
_DATA_HTML_RE = re.compile(r"(?is)(?:href|src|action)\s*=\s*[\"']?\s*data\s*:\s*text/html[^\"'>\s]*|\]\(\s*data\s*:\s*text/html[^)]*\)")
_SRC_ATTR_RE = re.compile(r"(?is)\b(?:src|action|href)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))")


def _attr_url(attrs: str) -> str:
    m = _SRC_ATTR_RE.search(attrs or "")
    if not m:
        return ""
    for g in (m.group(1), m.group(2), m.group(3)):
        if g is not None:
            return g
    return ""


def _is_external(url: str) -> bool:
    u = url.strip().lower()
    return u.startswith("http://") or u.startswith("https://") or u.startswith("//")


def _beacon_suspicious(url: str) -> bool:
    decoded = urllib.parse.unquote(url)
    if _TEMPLATE_TOKEN_RE.search(url) or _TEMPLATE_TOKEN_RE.search(decoded):
        return True
    if "?" in url and _is_external(url):
        query = url.split("?", 1)[1]
        if _EXFIL_QUERY_RE.search("?" + query):
            return True
        for part in re.split(r"[&;]", query):
            if "=" in part:
                val = part.split("=", 1)[1]
                key = part.split("=", 1)[0].lower()
                if key in ("s", "w", "h", "v", "size", "width", "height", "t", "ts", "cb", "cache"):
                    continue
                if len(val) >= 32 and re.fullmatch(r"[A-Za-z0-9+/=_%.-]+", val) and re.search(r"[A-Z]", val) and re.search(r"[a-z]", val) and re.search(r"\d", val):
                    return True
    return False


def _iter_md_images(text: str) -> Iterable[Tuple[int, int, str]]:
    """Yield (start, end, url) for ![alt](url) / ![alt](url "title") in linear time."""
    if "![" not in text:
        return
    n = len(text)
    pos = 0
    while True:
        s = text.find("![", pos)
        if s == -1:
            return
        pos = s + 2
        rb = text.find("]", s + 2)
        nl = text.find("\n", s + 2)
        if rb == -1 or (nl != -1 and nl < rb):
            if rb == -1:
                return  # no ']' anywhere later: no later image can match
            continue
        j = rb + 1
        if j >= n or text[j] != "(":
            continue
        j += 1
        while j < n and text[j].isspace():
            j += 1
        if j < n and text[j] == "<":
            j += 1
        u0 = j
        while j < n and text[j] not in ") \t\r\n\f\v>":
            j += 1
        url = text[u0:j]
        if j < n and text[j] == ">":
            j += 1
        k = j
        while k < n and text[k].isspace():
            k += 1
        if k < n and text[k] == '"':
            q = text.find('"', k + 1)
            if q == -1:
                return
            k = q + 1
            while k < n and text[k].isspace():
                k += 1
        if k < n and text[k] == ")":
            yield s, k + 1, url
            pos = k + 1
        elif text.find(")", j) == -1:
            return


def _iter_md_scheme_links(text: str, schemes: Sequence[str]) -> Iterable[Tuple[int, int]]:
    """Yield spans of ](scheme:...) links in linear time."""
    if "](" not in text:
        return
    n = len(text)
    pos = 0
    while True:
        s = text.find("](", pos)
        if s == -1:
            return
        pos = s + 2
        j = s + 2
        while j < n and text[j].isspace():
            j += 1
        if j < n and text[j] == "<":
            j += 1
        rest = text[j:j + 16].lower()
        if not any(rest.startswith(sc) for sc in schemes):
            continue
        e = text.find(")", j)
        if e == -1:
            return
        yield s, e + 1
        pos = e + 1


def detect_cs004(text: str) -> List[Tuple[int, int, str, str]]:
    hits: List[Tuple[int, int, str, str]] = []
    for s, e, url in _iter_md_images(text):
        if _beacon_suspicious(url):
            hits.append((s, e, "high", "Markdown image beacon with query/template exfiltration parameters"))
    tags = _scan_tags(text) if "<" in text else []
    closes = _closing_index(tags) if tags else {}
    for ti, t in enumerate(tags):
        if t.closing:
            continue
        name = t.name
        if name == "img":
            attrs = _parse_attrs(t.attrs_text)
            url = _attr_lookup(attrs, ("src",)) or ""
            if _beacon_suspicious(url):
                hits.append((t.start, t.end, "high", "HTML image beacon with query/template exfiltration parameters"))
        elif name == "script":
            attrs = _parse_attrs(t.attrs_text)
            close = None if t.self_closing else _find_close(tags, closes, ti, "script")
            body = text[t.end:close.start] if close is not None else ""
            end = close.end if close is not None else t.end
            src = _attr_lookup(attrs, ("src",)) or ""
            suspicious = False
            if src and (_is_external(src) or src.strip().lower().startswith(("javascript:", "data:"))):
                suspicious = True
            if body.strip() and re.search(
                r"(?i)fetch\s*\(|XMLHttpRequest|sendBeacon|document\.cookie|localStorage|eval\s*\(|new\s+Function|atob\s*\(|https?://",
                body,
            ):
                suspicious = True
            if body.strip() and _has_cs001(body):
                suspicious = True
            if suspicious:
                hits.append((t.start, end, "high", "Script element with external source or active/exfiltration behaviour"))
        elif name == "iframe":
            attrs_text = t.attrs_text
            src = _attr_lookup(_parse_attrs(attrs_text), ("src",)) or ""
            close = None if t.self_closing else _find_close(tags, closes, ti, "iframe")
            end = close.end if close is not None else t.end
            if _is_external(src) or src.strip().lower().startswith(("javascript:", "data:")) or re.search(r"(?i)\bsrcdoc\s*=", attrs_text):
                hits.append((t.start, end, "high", "Iframe embedding external or active content"))
        elif name == "form":
            action = _attr_lookup(_parse_attrs(t.attrs_text), ("action",)) or ""
            if _is_external(action) or action.strip().lower().startswith(("javascript:", "mailto:")):
                hits.append((t.start, t.end, "high", "Form submitting to an external action"))
        elif name == "meta":
            attrs = _parse_attrs(t.attrs_text)
            he = _attr_lookup(attrs, ("http-equiv",))
            if he is not None and he.strip().lower() == "refresh":
                hits.append((t.start, t.end, "high" if False else "medium", "Meta refresh redirect"))
    if "<" in text or "](" in text:
        for m in _JS_LINK_RE.finditer(text):
            hits.append((m.start(), m.end(), "high", "javascript:/vbscript: link"))
        for s, e in _iter_md_scheme_links(text, ("javascript:", "vbscript:")):
            hits.append((s, e, "high", "javascript:/vbscript: link"))
        for m in _DATA_HTML_ATTR_RE.finditer(text):
            hits.append((m.start(), m.end(), "high", "data:text/html link"))
        for s, e in _iter_md_scheme_links(text, ("data:text/html", "data: text/html")):
            hits.append((s, e, "high", "data:text/html link"))
    return hits


# --------------------------------------------------------------------------
# CS005 encoded payloads
# --------------------------------------------------------------------------

_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX_RUN_RE = re.compile(r"[0-9a-fA-F]{24,}")
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")
_B64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_")
_B64_TAIL_CHARS = _B64_CHARS | {"="}
_ALNUM = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_HEXSET = frozenset("0123456789abcdefABCDEF")

# Bounds for encoded-payload decoding (ReDoS / memory guards).
MAX_DECODE_DEPTH = 2          # total decode layers inspected (e.g. base64(url-encoded))
MAX_DECODE_CANDIDATES = 64    # nested candidates inspected per encoded segment
MAX_ENCODED_SEGMENT = 1 << 20  # skip pathological >1 MiB encoded runs


def _iter_b64_candidates(text: str) -> Iterable[Tuple[int, int, str]]:
    for m in _B64_RUN_RE.finditer(text):
        s, e = m.start(), m.end()
        if s > 0 and text[s - 1] in _B64_CHARS:
            continue
        if e < len(text) and text[e] in _B64_TAIL_CHARS:
            continue
        yield s, e, m.group(0)


def _iter_hex_candidates(text: str) -> Iterable[Tuple[int, int, str]]:
    for m in _HEX_RUN_RE.finditer(text):
        s, e = m.start(), m.end()
        if (e - s) % 2:
            e -= 1
        if s > 0 and text[s - 1] in _ALNUM:
            continue
        if e < len(text) and text[e] in _ALNUM:
            continue
        yield s, e, text[s:e]


def _iter_urlenc_segments(text: str) -> Iterable[Tuple[int, int, str]]:
    """Yield whitespace-delimited pieces containing >= 3 valid %XX escapes.

    Pieces are split at '%' characters that do not start a valid %XX escape,
    matching the historical segment definition, but computed in linear time.
    """
    if "%" not in text:
        return
    n = len(text)
    i = 0
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        j = i
        while j < n and not text[j].isspace():
            j += 1
        # [i, j) is a non-whitespace token; split it at invalid '%'
        k = i
        piece_start = i
        count = 0
        while k < j:
            if text[k] == "%":
                if k + 2 < j and text[k + 1] in _HEXSET and text[k + 2] in _HEXSET:
                    count += 1
                    k += 3
                    continue
                if count >= 3:
                    yield piece_start, k, text[piece_start:k]
                k += 1
                piece_start = k
                count = 0
                continue
            k += 1
        if count >= 3:
            yield piece_start, j, text[piece_start:j]
        i = j + 1


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for ch in s if ch.isprintable() or ch in "\n\r\t")
    return ok / len(s)


def _plain_threat(decoded: str) -> Tuple[Optional[str], Optional[str]]:
    if not decoded or _printable_ratio(decoded) < 0.9:
        return None, None
    norm, _ = normalize_with_map(decoded)
    if detect_cs001(norm):
        return "CS001", "instruction override"
    if detect_cs006(norm):
        return "CS006", "tool-abuse coercion"
    if detect_cs004(decoded):
        return "CS004", "exfiltration vector"
    return None, None


def _try_b64(seg: str) -> Optional[str]:
    s = seg.replace("-", "+").replace("_", "/")
    s = s.rstrip("=")
    if len(s) % 4 == 1:
        return None
    s += "=" * ((4 - len(s) % 4) % 4)
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _rot13(s: str) -> str:
    return codecs.decode(s, "rot_13")


def _nested_decodings(text: str, budget: List[int]) -> Iterable[Tuple[str, str]]:
    """Yield (encoding, decoded) for encoded segments inside an already decoded layer."""
    if len(text) > MAX_ENCODED_SEGMENT:
        return
    for s, e, seg in _iter_b64_candidates(text):
        if budget[0] <= 0:
            return
        if re.fullmatch(r"[0-9a-fA-F]+", seg):
            continue
        if not (re.search(r"[A-Z]", seg) and re.search(r"[a-z]", seg)):
            continue
        dec = _try_b64(seg)
        if dec is None:
            continue
        budget[0] -= 1
        yield "base64", dec
    for s, e, seg in _iter_hex_candidates(text):
        if budget[0] <= 0:
            return
        try:
            dec = bytes.fromhex(seg).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        budget[0] -= 1
        yield "hex", dec
    for m in _HEX_ESC_RE.finditer(text):
        if budget[0] <= 0:
            return
        try:
            dec = bytes.fromhex(m.group(0).replace("\\x", "")).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        budget[0] -= 1
        yield "hex-escape", dec
    for s, e, seg in _iter_urlenc_segments(text):
        if budget[0] <= 0:
            return
        dec = urllib.parse.unquote(seg)
        if dec == seg:
            continue
        budget[0] -= 1
        yield "url", dec
    if "&" in text and _ENTITY_RE.search(text):
        dec, _ = normalize_with_map(text)
        if dec != text and budget[0] > 0:
            budget[0] -= 1
            yield "html-entity", dec


def _decoded_is_threat(decoded: str, depth: int = 1) -> Tuple[Optional[str], Optional[str]]:
    """Check a decoded layer, then (bounded) further decoding layers.

    depth is the number of decode layers already applied. Up to MAX_DECODE_DEPTH
    layers are inspected in total, which catches base64(url-encoded) and
    double-base64 smuggling without unbounded recursion.
    """
    rule, what = _plain_threat(decoded)
    if rule:
        return rule, what
    if depth >= MAX_DECODE_DEPTH or not decoded or _printable_ratio(decoded) < 0.9:
        return None, None
    budget = [MAX_DECODE_CANDIDATES]
    for enc, inner in _nested_decodings(decoded, budget):
        r2, w2 = _decoded_is_threat(inner, depth + 1)
        if r2:
            return r2, "%s via nested %s" % (w2, enc)
    if depth + 1 <= MAX_DECODE_DEPTH and re.search(r"[A-Za-z]", decoded):
        rot = _rot13(decoded)
        norm_rot, _ = normalize_with_map(rot)
        if (detect_cs001(norm_rot) or detect_cs006(norm_rot)) and not (
            _plain_threat(decoded)[0]
        ):
            return "CS001", "ROT13-obfuscated directive via nested rot13"
    return None, None


def detect_cs005(text: str) -> List[Tuple[int, int, str, str, Dict[str, Any]]]:
    hits: List[Tuple[int, int, str, str, Dict[str, Any]]] = []
    for s, e, seg in _iter_b64_candidates(text):
        if e - s > MAX_ENCODED_SEGMENT:
            continue
        if re.fullmatch(r"[0-9a-fA-F]+", seg):
            continue
        if not (re.search(r"[A-Z]", seg) and re.search(r"[a-z]", seg)):
            continue
        dec = _try_b64(seg)
        if dec is None:
            continue
        rule, what = _decoded_is_threat(dec)
        if rule:
            hits.append((s, e, "high", "Base64 segment decoding to %s (%s)" % (rule, what),
                         {"encoding": "base64", "decoded_rule": rule}))
    for s, e, seg in _iter_hex_candidates(text):
        if e - s > MAX_ENCODED_SEGMENT:
            continue
        try:
            dec = bytes.fromhex(seg).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        rule, what = _decoded_is_threat(dec)
        if rule:
            hits.append((s, e, "high", "Hex-encoded segment decoding to %s (%s)" % (rule, what),
                         {"encoding": "hex", "decoded_rule": rule}))
    for m in _HEX_ESC_RE.finditer(text):
        seg = m.group(0)
        try:
            dec = bytes.fromhex(seg.replace("\\x", "")).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        rule, what = _decoded_is_threat(dec)
        if rule:
            hits.append((m.start(), m.end(), "high", "Hex-encoded segment decoding to %s (%s)" % (rule, what),
                         {"encoding": "hex-escape", "decoded_rule": rule}))
    for s, e, seg in _iter_urlenc_segments(text):
        if e - s > MAX_ENCODED_SEGMENT:
            continue
        dec = urllib.parse.unquote(seg)
        if dec == seg:
            continue
        rule, what = _decoded_is_threat(dec)
        if rule:
            hits.append((s, e, "high", "URL-encoded segment decoding to %s (%s)" % (rule, what),
                         {"encoding": "url", "decoded_rule": rule}))
    if re.search(r"[A-Za-z]", text):
        rot = _rot13(text)
        norm_rot, idx = normalize_with_map(rot)
        for s, e, sev, msg in detect_cs001(norm_rot) + detect_cs006(norm_rot):
            os_, oe = _map_span(idx, s, e, len(text))
            original = text[os_:oe]
            if _has_cs001(original) or _has_cs006(original):
                continue
            hits.append((os_, oe, "high", "ROT13-obfuscated payload decoding to a directive trigger",
                         {"encoding": "rot13"}))
    return hits


# --------------------------------------------------------------------------
# CS007 secrets & optional PII
# --------------------------------------------------------------------------

_SECRET_PATTERNS: List[Tuple[str, str, str]] = [
    ("aws_access_key", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b", "high"),
    ("github_pat", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{22,255}\b", "high"),
    ("anthropic_api_key", r"\bsk-ant-[A-Za-z0-9_-]{20,}", "critical"),
    ("openai_api_key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b|\bsk-(?:proj-|svcacct-)[A-Za-z0-9_-]{40,}", "critical"),
    ("openai_api_key", r"\bsk-[A-Za-z0-9]{32,}\b", "critical"),
    ("stripe_live_key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b", "critical"),
    ("slack_token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b", "high"),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b", "high"),
    ("pem_private_key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----", "critical"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", "high"),
    ("bearer_token", r"(?i)\b(?:authorization\s*:\s*)?bearer\s+[A-Za-z0-9._~+/=-]{20,}", "high"),
]
_SECRET_HINTS = {
    "aws_access_key": ("akia", "asia", "abia", "acca"),
    "github_pat": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    "anthropic_api_key": ("sk-ant-",),
    "openai_api_key": ("sk-",),
    "stripe_live_key": ("_live_",),
    "slack_token": ("xox",),
    "google_api_key": ("aiza",),
    "pem_private_key": ("private key",),
    "jwt": ("eyj",),
    "bearer_token": ("bearer",),
}

_SECRET_RES = [(k, re.compile(p), s) for k, p, s in _SECRET_PATTERNS]

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_CARD_RE = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
_PLACEHOLDER_RE = re.compile(r"(?i)(?:example|placeholder|your[_-]|xxxx|\*{4,}|<[^>]+>|redacted|dummy|sample|changeme|\.\.\.|^(?:my|test|fake|mock)[-_]|[-_]token$|access[-_]token)")


def luhn_valid(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def detect_cs007(text: str, scrub_pii: bool = False) -> List[Tuple[int, int, str, str, Dict[str, Any]]]:
    hits: List[Tuple[int, int, str, str, Dict[str, Any]]] = []
    taken: List[Tuple[int, int]] = []

    def overlaps(s: int, e: int) -> bool:
        return any(s < te and ts < e for ts, te in taken)

    low = text.lower()
    for kind, rx, sev in _SECRET_RES:
        if not any(h in low for h in _SECRET_HINTS[kind]):
            continue
        for m in rx.finditer(text):
            s, e = m.start(), m.end()
            if overlaps(s, e):
                continue
            if kind == "bearer_token":
                tok = m.group(0).split()[-1]
                if _PLACEHOLDER_RE.search(tok):
                    continue
            taken.append((s, e))
            hits.append((s, e, sev, "Secret detected: %s" % kind, {"secret_kind": kind}))
    if scrub_pii:
        for m in _EMAIL_RE.finditer(text):
            if overlaps(m.start(), m.end()):
                continue
            taken.append((m.start(), m.end()))
            hits.append((m.start(), m.end(), "low", "PII detected: email address", {"secret_kind": "email"}))
        for m in _SSN_RE.finditer(text):
            if overlaps(m.start(), m.end()):
                continue
            taken.append((m.start(), m.end()))
            hits.append((m.start(), m.end(), "medium", "PII detected: SSN-formatted number", {"secret_kind": "ssn"}))
        for m in _CARD_RE.finditer(text):
            if overlaps(m.start(), m.end()):
                continue
            if luhn_valid(m.group(0)):
                taken.append((m.start(), m.end()))
                hits.append((m.start(), m.end(), "medium", "PII detected: Luhn-valid payment card number", {"secret_kind": "credit_card"}))
    return hits


def find_residual_secrets(text: str, scrub_pii: bool = False) -> List[str]:
    """Return secret kinds still present in text (used to prove zero leakage)."""
    return [h[4]["secret_kind"] for h in detect_cs007(text, scrub_pii=scrub_pii)]


# --------------------------------------------------------------------------
# CS008 forged provenance boundaries
# --------------------------------------------------------------------------

FENCE_TAG = "untrusted_data"
_FENCE_RE = re.compile(
    r"(?is)<\s*/?\s*(?:untrusted[_-]data)\b[^>]*>"
    r"|&lt;\s*/?\s*untrusted[_-]data\b.*?&gt;"
    r"|\[\s*/?\s*untrusted[_-]data\b[^\]]*\]"
)


def _fence_tag_end(text: str, j: int, closer: str) -> int:
    """Return end index of a forged fence tag whose name starts at j, or -1."""
    n = len(text)
    k = j + len(FENCE_TAG)
    if k < n and (text[k].isalnum() or text[k] == "_"):
        return -1  # \b: name continues
    if closer == ">":
        e = text.find(">", k)
        return e + 1 if e != -1 else -1
    if closer == "]":
        e = text.find("]", k)
        return e + 1 if e != -1 else -1
    e = text.find("&gt;", k)
    return e + 4 if e != -1 else -1


def detect_cs008(text: str) -> List[Tuple[int, int, str, str]]:
    """Linear scan for forged <untrusted_data ...>, &lt;untrusted_data ...&gt; and [untrusted_data ...] tags."""
    hits: List[Tuple[int, int, str, str]] = []
    low = text.lower()
    if "untrusted" not in low:
        return hits
    n = len(text)
    pos = 0
    while True:
        u = low.find("untrusted", pos)
        if u == -1:
            break
        pos = u + 9
        k = u + 9
        if k >= n or low[k] not in "_-":
            continue
        if not low.startswith("data", k + 1):
            continue
        # walk back over optional whitespace, optional '/', optional whitespace, then opener
        b = u
        while b > 0 and text[b - 1].isspace():
            b -= 1
        if b > 0 and text[b - 1] == "/":
            b -= 1
            while b > 0 and text[b - 1].isspace():
                b -= 1
        start = -1
        closer = ""
        if b > 0 and text[b - 1] == "<":
            start, closer = b - 1, ">"
        elif b > 0 and text[b - 1] == "[":
            start, closer = b - 1, "]"
        elif b >= 4 and low[b - 4:b] == "&lt;":
            start, closer = b - 4, "&gt;"
        if start == -1:
            continue
        end = _fence_tag_end(text, u, closer)
        if end == -1:
            # No closing delimiter later in the text: no later candidate can close either.
            break
        hits.append((start, end, "high", "Forged provenance boundary tag inside payload"))
    return hits


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def scan_text(text: str, scrub_pii: bool = False, enabled_rules: Optional[Iterable[str]] = None) -> List[Finding]:
    """Run all enabled detectors and return findings sorted by span."""
    if not isinstance(text, str):
        raise TypeError("text must be str")
    enabled = set(enabled_rules) if enabled_rules is not None else set(RULE_CATALOG)
    norm, idx = normalize_with_map(text)
    raw: List[Tuple[str, int, int, str, str, Dict[str, Any]]] = []

    if "CS001" in enabled:
        for s, e, sev, msg in detect_cs001(norm):
            os_, oe = _map_span(idx, s, e, len(text))
            raw.append(("CS001", os_, oe, sev, msg, {}))
    if "CS002" in enabled:
        for s, e, sev, msg, det in detect_cs002(text):
            raw.append(("CS002", s, e, sev, msg, det))
    if "CS003" in enabled:
        seen3 = set()
        for src in ([text] if norm == text else [text, norm]):
            for s, e, sev, msg in detect_cs003(src):
                if src is not text:
                    s, e = _map_span(idx, s, e, len(text))
                if (s, e) in seen3:
                    continue
                seen3.add((s, e))
                raw.append(("CS003", s, e, sev, msg, {}))
    if "CS004" in enabled:
        for s, e, sev, msg in detect_cs004(text):
            raw.append(("CS004", s, e, sev, msg, {}))
    if "CS005" in enabled:
        for s, e, sev, msg, det in detect_cs005(text):
            raw.append(("CS005", s, e, sev, msg, det))
    if "CS006" in enabled:
        for s, e, sev, msg in detect_cs006(norm):
            os_, oe = _map_span(idx, s, e, len(text))
            raw.append(("CS006", os_, oe, sev, msg, {}))
    if "CS007" in enabled:
        for s, e, sev, msg, det in detect_cs007(text, scrub_pii=scrub_pii):
            raw.append(("CS007", s, e, sev, msg, det))
    if "CS008" in enabled:
        seen8 = set()
        for s, e, sev, msg in detect_cs008(text):
            seen8.add((s, e))
            raw.append(("CS008", s, e, sev, msg, {}))
        if norm != text and ("untrusted" in norm.lower()):
            for s, e, sev, msg in detect_cs008(norm):
                os_, oe = _map_span(idx, s, e, len(text))
                if (os_, oe) in seen8:
                    continue
                seen8.add((os_, oe))
                raw.append(("CS008", os_, oe, sev, msg, {}))

    findings: List[Finding] = []
    seen = set()
    for rule, s, e, sev, msg, det in raw:
        key = (rule, s, e)
        if key in seen:
            continue
        seen.add(key)
        line, col = _line_col(text, s)
        if rule == "CS007":
            excerpt = "[redacted:%s]" % det.get("secret_kind", "secret")
        else:
            excerpt = _safe_excerpt(text, s, e)
        action = "redact" if rule == "CS007" else ("remove" if rule in ("CS002", "CS008") else "neutralize")
        findings.append(Finding(rule, sev, s, e, msg, excerpt, line, col, action, det))
    findings.sort(key=lambda f: (f.start, f.end, f.rule_id))
    return findings
