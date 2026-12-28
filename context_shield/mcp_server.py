"""Zero-dependency stdio JSON-RPC 2.0 MCP server for ContextShield (Content-Length + NDJSON framing)."""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO, Dict, List, Optional, Tuple

from . import __version__
from .rules import RULE_CATALOG, SEVERITIES
from .sanitizer import MODES, InputTooLargeError, SanitizeOptions, inspect_payload, sanitize_batch, sanitize_text, verify_fence

PROTOCOL_VERSION = "2024-11-05"
MAX_MESSAGE_BYTES = 16 * 1024 * 1024
MAX_HEADER_LINES = 32
MAX_TEXT_CHARS = 8 * 1024 * 1024
MAX_BATCH_ITEMS = 5000

_MODE_PROP = {"type": "string", "enum": list(MODES), "description": "strip (default), quarantine, or block"}
_MAX_BYTES_PROP = {"type": "integer", "minimum": 1,
                  "description": "Optional guard: reject text larger than this many UTF-8 bytes with a structured input_too_large error"}
_FAIL_PROP = {"type": "string", "enum": list(SEVERITIES), "description": "Severity threshold (default high)"}

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "sanitize_text",
        "description": "Sanitize one untrusted text/HTML/Markdown/email/web payload. Returns provenance-fenced output plus a JSON sanitization receipt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "mode": _MODE_PROP,
                "fail_on": _FAIL_PROP,
                "source": {"type": "string", "description": "Provenance label recorded in the fence"},
                "scrub_pii": {"type": "boolean", "description": "Also scrub emails, SSNs, Luhn-valid cards"},
                "fence": {"type": "boolean", "description": "Wrap output in a nonce fence (default true)"},
                "max_bytes": _MAX_BYTES_PROP,
            },
            "required": ["text"],
        },
    },
    {
        "name": "sanitize_batch",
        "description": "Sanitize a list of RAG chunks/documents (strings or {id, text, source}) with per-chunk receipts and summary counts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "items": {"type": "array"},
                "mode": _MODE_PROP,
                "fail_on": _FAIL_PROP,
                "source": {"type": "string"},
                "scrub_pii": {"type": "boolean"},
                "fence": {"type": "boolean"},
                "max_bytes": _MAX_BYTES_PROP,
            },
            "required": ["items"],
        },
    },
    {
        "name": "inspect_payload",
        "description": "Read-only threat scan returning CS001-CS008 findings and a risk score without modifying the text.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "fail_on": _FAIL_PROP,
                "scrub_pii": {"type": "boolean"},
                "max_bytes": _MAX_BYTES_PROP,
            },
            "required": ["text"],
        },
    },
    {
        "name": "verify_fence",
        "description": "Verify a fenced payload's nonce integrity, SHA-256 digest, and absence of forged boundary escapes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "fenced_text": {"type": "string"},
                "expected_nonce": {"type": "string"},
            },
            "required": ["fenced_text"],
        },
    },
    {
        "name": "shield_policy_info",
        "description": "Return active rules, severities, thresholds, and mode configuration.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class ToolInputError(ValueError):
    pass


def _opts(args: Dict[str, Any]) -> SanitizeOptions:
    o = SanitizeOptions(
        mode=args.get("mode", "strip"),
        fail_on=args.get("fail_on", "high"),
        scrub_pii=bool(args.get("scrub_pii", False)),
        fence=bool(args.get("fence", True)),
        source=str(args.get("source", "mcp")),
        max_bytes=args.get("max_bytes"),
    )
    try:
        o.validate()
    except ValueError as exc:
        raise ToolInputError(str(exc)) from exc
    return o


def _text_arg(args: Dict[str, Any], key: str) -> str:
    if key not in args:
        raise ToolInputError("missing required argument '%s'" % key)
    v = args[key]
    if not isinstance(v, str):
        raise ToolInputError("'%s' must be a string" % key)
    if len(v) > MAX_TEXT_CHARS:
        raise ToolInputError("'%s' exceeds %d characters" % (key, MAX_TEXT_CHARS))
    return v


def _public(res: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "sanitized_text": res["sanitized_text"],
        "fenced_text": res["fenced_text"],
        "receipt": res["receipt"],
        "threshold_exceeded": res["threshold_exceeded"],
        "blocked": res["blocked"],
    }


def dispatch_tool(name: str, args: Any) -> Dict[str, Any]:
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise ToolInputError("arguments must be an object")
    if name == "sanitize_text":
        text = _text_arg(args, "text")
        return _public(sanitize_text(text, _opts(args)))
    if name == "sanitize_batch":
        items = args.get("items")
        if not isinstance(items, list):
            raise ToolInputError("'items' must be an array")
        if len(items) > MAX_BATCH_ITEMS:
            raise ToolInputError("batch exceeds %d items" % MAX_BATCH_ITEMS)
        for it in items:
            t = it if isinstance(it, str) else (it.get("text") if isinstance(it, dict) else None)
            if isinstance(t, str) and len(t) > MAX_TEXT_CHARS:
                raise ToolInputError("batch item exceeds %d characters" % MAX_TEXT_CHARS)
        try:
            return sanitize_batch(items, _opts(args))
        except InputTooLargeError:
            raise
        except (TypeError, ValueError) as exc:
            raise ToolInputError(str(exc)) from exc
    if name == "inspect_payload":
        text = _text_arg(args, "text")
        try:
            return inspect_payload(text, scrub_pii=bool(args.get("scrub_pii", False)), fail_on=args.get("fail_on", "high"),
                                   max_bytes=args.get("max_bytes"))
        except InputTooLargeError:
            raise
        except ValueError as exc:
            raise ToolInputError(str(exc)) from exc
    if name == "verify_fence":
        fenced = _text_arg(args, "fenced_text")
        exp = args.get("expected_nonce")
        if exp is not None and not isinstance(exp, str):
            raise ToolInputError("'expected_nonce' must be a string")
        return verify_fence(fenced, exp)
    if name == "shield_policy_info":
        return {
            "tool": "context-shield",
            "version": __version__,
            "rules": RULE_CATALOG,
            "modes": list(MODES),
            "default_mode": "strip",
            "severities": list(SEVERITIES),
            "default_fail_on": "high",
            "pii_scrubbing_default": False,
            "fence_format": '<untrusted_data nonce="..." source="..." sha256="..."> ... </untrusted_data>',
        }
    raise KeyError("Unknown tool: %s" % name)


def _err(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_jsonrpc_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if not isinstance(method, str):
        return _err(req_id, -32600, "Invalid Request: missing method")
    if "id" not in msg or method.startswith("notifications/"):
        return None
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "context-shield-mcp", "version": __version__},
        }}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return _err(req_id, -32602, "Invalid params: tools/call requires 'name'")
        try:
            result_obj = dispatch_tool(params["name"], params.get("arguments"))
            return {"jsonrpc": "2.0", "id": req_id, "result": {
                "content": [{"type": "text", "text": json.dumps(result_obj, indent=2, ensure_ascii=True)}],
                "isError": False,
            }}
        except KeyError as exc:
            return _err(req_id, -32602, str(exc).strip("'"))
        except InputTooLargeError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "result": {
                "content": [{"type": "text", "text": json.dumps(exc.to_dict(), sort_keys=True)}],
                "isError": True,
            }}
        except ToolInputError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "result": {
                "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                "isError": True,
            }}
        except Exception as exc:  # pragma: no cover - defensive
            return _err(req_id, -32603, "Internal error: %s" % type(exc).__name__)
    return _err(req_id, -32601, "Method not found: %s" % method)


def read_framed_message(stream: BinaryIO) -> Tuple[Optional[Dict[str, Any]], str]:
    while True:
        first_line = stream.readline(MAX_MESSAGE_BYTES + 2)
        if not first_line:
            return None, "ndjson"
        stripped = first_line.strip()
        if not stripped:
            continue
        if stripped.startswith(b"{") or stripped.startswith(b"["):
            if len(first_line) > MAX_MESSAGE_BYTES:
                raise ValueError("NDJSON message exceeds MAX_MESSAGE_BYTES")
            try:
                obj = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("Malformed NDJSON message: %s" % exc) from exc
            if not isinstance(obj, dict):
                raise ValueError("JSON-RPC message must be an object")
            return obj, "ndjson"
        headers: Dict[str, str] = {}
        line = first_line
        count = 0
        while True:
            if line in (b"\r\n", b"\n"):
                break
            count += 1
            if count > MAX_HEADER_LINES:
                raise ValueError("Too many framing headers")
            try:
                decoded = line.decode("ascii").strip()
            except UnicodeDecodeError as exc:
                raise ValueError("Non-ASCII framing header") from exc
            if ":" not in decoded:
                raise ValueError("Malformed framing header")
            k, v = decoded.split(":", 1)
            headers[k.strip().lower()] = v.strip()
            line = stream.readline(4096)
            if not line:
                raise ValueError("Unexpected EOF while reading framing headers")
        if "content-length" not in headers:
            raise ValueError("Missing Content-Length header")
        try:
            length = int(headers["content-length"])
        except ValueError as exc:
            raise ValueError("Invalid Content-Length") from exc
        if length <= 0 or length > MAX_MESSAGE_BYTES:
            raise ValueError("Content-Length out of bounds: %d" % length)
        body = stream.read(length)
        if len(body) != length:
            raise ValueError("Truncated message body")
        try:
            obj = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Malformed JSON body: %s" % exc) from exc
        if not isinstance(obj, dict):
            raise ValueError("JSON-RPC message must be an object")
        return obj, "content-length"


def write_framed_message(stream: BinaryIO, payload: Dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if framing == "content-length":
        stream.write(b"Content-Length: %d\r\n\r\n" % len(encoded))
        stream.write(encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def run_stdio_server(in_stream: Optional[BinaryIO] = None, out_stream: Optional[BinaryIO] = None) -> int:
    inp = in_stream if in_stream is not None else sys.stdin.buffer
    out = out_stream if out_stream is not None else sys.stdout.buffer
    while True:
        try:
            msg, framing = read_framed_message(inp)
        except ValueError as exc:
            write_framed_message(out, _err(None, -32700, "Parse error: %s" % exc), "ndjson")
            return 2
        if msg is None:
            return 0
        resp = handle_jsonrpc_message(msg)
        if resp is not None:
            write_framed_message(out, resp, framing)


def main() -> int:
    return run_stdio_server()


if __name__ == "__main__":
    raise SystemExit(main())
